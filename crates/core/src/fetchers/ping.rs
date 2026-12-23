use crate::{
    fetcher::{Fetcher, ScanContext},
    limits,
    result::FetchValue,
};
use async_trait::async_trait;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

// Modulo a basso livello per il ping ICMP:
// puntare a fetchers/icmp.rs senza toccare fetchers/mod.rs.
#[path = "icmp.rs"]
mod icmp;
use icmp::ProbeOutcome;

/// Verifica se l'host risponde (ICMP non privilegiato, fallback TCP).
pub struct PingFetcher;

#[async_trait]
impl Fetcher for PingFetcher {
    fn name(&self) -> &'static str {
        "ping"
    }

    /// Ping ICMP non privilegiato. Con `tcp_probe` attivo (default) le sonde
    /// TCP sulle porte di `probe_ports` girano in parallelo al ping: l'host
    /// e vivo se ICMP o una sonda TCP rispondono. Se il socket ICMP non e
    /// disponibile si ripiega su TCP connect sulle porte configurate.
    /// Restituisce Alive o Dead, oppure Error se le risorse di sistema sono
    /// esaurite (risultato non affidabile); mai panic. Gli indirizzi non
    /// IPv4 sono Considerati morti perche l'MVP supporta solo IPv4 (vedi SPEC).
    async fn fetch(&self, ip: IpAddr, ctx: &ScanContext) -> FetchValue {
        let IpAddr::V4(ipv4) = ip else {
            return FetchValue::Dead;
        };
        if ctx.config.tcp_probe {
            return fetch_parallel(ipv4, ctx).await;
        }
        match icmp_probe(ipv4, ctx).await {
            ProbeOutcome::Alive(rtt_ms) => FetchValue::Alive { rtt_ms },
            ProbeOutcome::TimedOut => FetchValue::Dead,
            ProbeOutcome::SocketUnavailable => tcp_fallback(ipv4, ctx).await,
            ProbeOutcome::ResourceExhausted => {
                FetchValue::Error("risorse di sistema esaurite".to_string())
            }
        }
    }
}

/// Esegue il ping ICMP e le sonde TCP in parallelo: si ritorna appena uno
/// dei due riporta Alive (prendendo il suo rtt), altrimenti si attende la
/// fine di entrambi. Rispetta ctx.cancel: alla cancellazione entrambe le
/// sonde terminano subito e il risultato e Dead.
async fn fetch_parallel(ipv4: Ipv4Addr, ctx: &ScanContext) -> FetchValue {
    let icmp_fut = icmp_probe(ipv4, ctx);
    let tcp_fut = tcp_probe(ipv4, ctx);
    tokio::pin!(icmp_fut, tcp_fut);
    let mut icmp: Option<ProbeOutcome> = None;
    let mut tcp: Option<TcpProbeOutcome> = None;
    while icmp.is_none() || tcp.is_none() {
        tokio::select! {
            outcome = &mut icmp_fut, if icmp.is_none() => icmp = Some(outcome),
            outcome = &mut tcp_fut, if tcp.is_none() => tcp = Some(outcome),
        }
        let icmp_alive = matches!(icmp, Some(ProbeOutcome::Alive(_)));
        let tcp_alive = matches!(tcp, Some(TcpProbeOutcome { alive: Some(_), .. }));
        if icmp_alive || tcp_alive {
            break;
        }
    }
    combine_outcomes(
        icmp.unwrap_or(ProbeOutcome::TimedOut),
        tcp.unwrap_or_default(),
    )
}

/// Combina gli esiti del ping ICMP e delle sonde TCP: Alive se uno dei due
/// risponde (prende il rtt del primo che risponde); Error se le risorse di
/// sistema sono esaurite e nessuna sonda e Alive; Dead altrimenti.
fn combine_outcomes(icmp: ProbeOutcome, tcp: TcpProbeOutcome) -> FetchValue {
    if let ProbeOutcome::Alive(rtt_ms) = icmp {
        return FetchValue::Alive { rtt_ms };
    }
    if let Some(rtt_ms) = tcp.alive {
        return FetchValue::Alive { rtt_ms };
    }
    if matches!(icmp, ProbeOutcome::ResourceExhausted) {
        return FetchValue::Error("risorse di sistema esaurite".to_string());
    }
    if tcp.fd_exhausted {
        return FetchValue::Error("troppi file aperti".to_string());
    }
    FetchValue::Dead
}

/// Esito delle sonde TCP: rtt della prima sonda che ha risposto (connessione
/// riuscita o rifiutata) e segnalazione di file descriptor esauriti su
/// almeno una sonda (risultato non affidabile).
#[derive(Default)]
struct TcpProbeOutcome {
    alive: Option<u32>,
    fd_exhausted: bool,
}

/// Esito della sonda TCP su una singola porta.
enum TcpProbeResult {
    /// Connessione riuscita o rifiutata: host vivo, con rtt in millisecondi.
    Alive(u32),
    /// File descriptor esauriti: risultato non affidabile.
    FdExhausted,
    /// Timeout o altro errore: nessuna risposta.
    NoAnswer,
}

/// Sonde TCP: una connect per ogni porta di `probe_ports`, tutte insieme
/// (JoinSet), ciascuna con timeout `timeout_ms`. Una connessione riuscita o
/// rifiutata ("connection refused") indica un host vivo: alla prima risposta
/// le sonde rimanenti vengono interrotte. Rispetta ctx.cancel e non va mai
/// in panic.
async fn tcp_probe(ipv4: Ipv4Addr, ctx: &ScanContext) -> TcpProbeOutcome {
    // Cancellazione gia richiesta: non si avviano sonde.
    if ctx.cancel.is_cancelled() {
        return TcpProbeOutcome::default();
    }
    let timeout = Duration::from_millis(ctx.config.timeout_ms.max(1));
    let mut set: JoinSet<TcpProbeResult> = JoinSet::new();
    for port in &ctx.config.probe_ports {
        set.spawn(probe_port(ipv4, *port, timeout));
    }
    let mut outcome = TcpProbeOutcome::default();
    loop {
        let next = tokio::select! {
            joined = set.join_next() => joined,
            _ = ctx.cancel.cancelled() => {
                set.abort_all();
                return outcome;
            }
        };
        match next {
            Some(Ok(TcpProbeResult::Alive(rtt_ms))) => {
                outcome.alive = Some(rtt_ms);
                set.abort_all();
                break;
            }
            Some(Ok(TcpProbeResult::FdExhausted)) => outcome.fd_exhausted = true,
            Some(Ok(TcpProbeResult::NoAnswer)) => {}
            // Task panicato o interrotto: il risultato non e affidabile,
            // si continua con le sonde gia raccolte.
            Some(Err(_)) | None => break,
        }
    }
    outcome
}

/// Connect verso una singola porta con il timeout indicato. Una connessione
/// riuscita o rifiutata indica un host vivo; i file descriptor esauriti sono
/// riportati a parte perche il risultato non sarebbe affidabile.
async fn probe_port(ipv4: Ipv4Addr, port: u16, timeout: Duration) -> TcpProbeResult {
    let start = Instant::now();
    let connecting = tokio::time::timeout(timeout, tokio::net::TcpStream::connect((ipv4, port)));
    match connecting.await {
        Ok(Ok(_)) => TcpProbeResult::Alive(elapsed_ms(start)),
        Ok(Err(error)) if error.kind() == ErrorKind::ConnectionRefused => {
            TcpProbeResult::Alive(elapsed_ms(start))
        }
        Ok(Err(error)) if limits::is_fd_exhausted(&error) => TcpProbeResult::FdExhausted,
        _ => TcpProbeResult::NoAnswer,
    }
}

/// Prova ICMP dentro spawn_blocking (syscall bloccanti), con rispetto del
/// CancellationToken: alla cancellazione si ritorna subito TimedOut.
async fn icmp_probe(ipv4: Ipv4Addr, ctx: &ScanContext) -> ProbeOutcome {
    let timeout = Duration::from_millis(ctx.config.timeout_ms.max(1));
    let cancel = ctx.cancel.clone();
    let probe = tokio::task::spawn_blocking(move || icmp::icmp_ping(ipv4, timeout));
    tokio::select! {
        joined = probe => joined.unwrap_or(ProbeOutcome::TimedOut),
        _ = cancel.cancelled() => ProbeOutcome::TimedOut,
    }
}

/// Fallback TCP: tenta la connect sulle porte configurate. Una connessione
/// riuscita o rifiutata ("connection refused") indica un host vivo; ogni
/// tentativo rispetta timeout_ms e il CancellationToken. Se la connect
/// fallisce per file descriptor esauriti il risultato non e affidabile:
/// si ritorna Error invece di Dead.
async fn tcp_fallback(ipv4: Ipv4Addr, ctx: &ScanContext) -> FetchValue {
    let timeout = Duration::from_millis(ctx.config.timeout_ms.max(1));
    for port in &ctx.config.ports {
        let start = Instant::now();
        let connecting =
            tokio::time::timeout(timeout, tokio::net::TcpStream::connect((ipv4, *port)));
        let outcome = tokio::select! {
            res = connecting => res.ok(),
            _ = ctx.cancel.cancelled() => return FetchValue::Dead,
        };
        let rtt_ms = elapsed_ms(start);
        match outcome {
            Some(Ok(_)) => return FetchValue::Alive { rtt_ms },
            Some(Err(error)) if error.kind() == ErrorKind::ConnectionRefused => {
                return FetchValue::Alive { rtt_ms }
            }
            Some(Err(error)) if limits::is_fd_exhausted(&error) => {
                return FetchValue::Error("troppi file aperti".to_string());
            }
            _ => continue, // timeout o altro errore: prova la porta successiva
        }
    }
    FetchValue::Dead
}

/// Millisecondi trascorsi da `start`, saturati a u32::MAX.
fn elapsed_ms(start: Instant) -> u32 {
    u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ScanConfig;
    use std::net::Ipv6Addr;
    use tokio_util::sync::CancellationToken;

    fn context(timeout_ms: u64, ports: Vec<u16>) -> ScanContext {
        ScanContext {
            config: ScanConfig {
                timeout_ms,
                ports,
                ..ScanConfig::default()
            },
            cancel: CancellationToken::new(),
        }
    }

    /// Contesto con impostazione esplicita del rilevamento TCP.
    fn context_with_probe(
        timeout_ms: u64,
        ports: Vec<u16>,
        tcp_probe: bool,
        probe_ports: Vec<u16>,
    ) -> ScanContext {
        ScanContext {
            config: ScanConfig {
                timeout_ms,
                ports,
                tcp_probe,
                probe_ports,
                ..ScanConfig::default()
            },
            cancel: CancellationToken::new(),
        }
    }

    /// Bind di un TcpListener su 127.0.0.1 con porta effimera; restituisce
    /// (listener, porta). Il listener va tenuto vivo per la durata del test.
    fn open_listener() -> (std::net::TcpListener, u16) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind su porta effimera");
        let port = listener.local_addr().expect("local_addr").port();
        (listener, port)
    }

    #[tokio::test]
    async fn localhost_risponde_alive() {
        let ctx = context(1000, vec![7]);
        let value = PingFetcher.fetch(IpAddr::from([127, 0, 0, 1]), &ctx).await;
        assert!(matches!(value, FetchValue::Alive { .. }));
    }

    #[tokio::test]
    async fn host_non_instradabile_morte_entro_timeout() {
        // 192.0.2.0/24: blocco di documentazione, non instradabile (RFC 5737).
        let ctx = context(300, vec![7]);
        let start = Instant::now();
        let value = PingFetcher.fetch(IpAddr::from([192, 0, 2, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "deve terminare entro il timeout"
        );
    }

    #[tokio::test]
    async fn ipv6_restituisce_morte_senza_panic() {
        let ctx = context(300, vec![7]);
        let value = PingFetcher
            .fetch(IpAddr::from(Ipv6Addr::LOCALHOST), &ctx)
            .await;
        assert_eq!(value, FetchValue::Dead);
    }

    #[tokio::test]
    async fn token_cancellato_restituisce_morte() {
        let ctx = context(5000, vec![7]);
        ctx.cancel.cancel();
        let value = PingFetcher.fetch(IpAddr::from([127, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
    }

    #[tokio::test]
    async fn fallback_tcp_rifiuto_connessione_conta_come_vivo() {
        // Su 127.0.0.1:7 nessuno ascolta: "connection refused" = host vivo.
        let ctx = context(1000, vec![7]);
        let value = tcp_fallback(Ipv4Addr::LOCALHOST, &ctx).await;
        assert!(matches!(value, FetchValue::Alive { .. }));
    }

    // ---- Sonde TCP di rilevamento (tcp_probe) ----

    /// a. Sonda TCP con una porta in ascolto su 127.0.0.1: host vivo.
    #[tokio::test]
    async fn sonda_tcp_con_porta_in_ascolto_alive() {
        let (_listener, port) = open_listener();
        let ctx = context_with_probe(1000, vec![7], true, vec![port]);
        let value = PingFetcher.fetch(IpAddr::from([127, 0, 0, 1]), &ctx).await;
        assert!(matches!(value, FetchValue::Alive { .. }));
    }

    /// b. Porta chiusa su 127.0.0.1: la connect viene rifiutata e l'host
    /// conta comunque come vivo (verificato sulla sola sonda TCP).
    #[tokio::test]
    async fn sonda_tcp_porta_chiusa_rifiutata_conta_come_vivo() {
        // Bind e rilascio immediato: la porta resta chiusa, la connect e
        // rifiutata ("connection refused" = host vivo).
        let port = {
            let (listener, port) = open_listener();
            drop(listener);
            port
        };
        let ctx = context_with_probe(1000, vec![7], true, vec![port]);
        let outcome = tcp_probe(Ipv4Addr::LOCALHOST, &ctx).await;
        assert!(
            outcome.alive.is_some(),
            "connessione rifiutata deve contare come vivo"
        );
    }

    /// c. Host non instradabile (192.0.2.1, RFC 5737) con tcp_probe attivo:
    /// ICMP e sonde TCP non rispondono, morte entro il timeout.
    #[tokio::test]
    async fn host_non_instradabile_con_tcp_probe_morte_entro_timeout() {
        let ctx = context_with_probe(300, vec![7], true, ScanConfig::default().probe_ports);
        let start = Instant::now();
        let value = PingFetcher.fetch(IpAddr::from([192, 0, 2, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "deve terminare entro il timeout"
        );
    }

    /// d. tcp_probe disattivato e ICMP senza risposta: morte come oggi.
    #[tokio::test]
    async fn senza_tcp_probe_icmp_senza_risposta_morte() {
        let ctx = context_with_probe(300, vec![7], false, vec![80]);
        let value = PingFetcher.fetch(IpAddr::from([192, 0, 2, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
    }

    /// e. Cancellazione con tcp_probe attivo: morte, senza attendere le sonde.
    #[tokio::test]
    async fn cancellazione_con_tcp_probe_restituisce_morte() {
        let ctx = context_with_probe(5000, vec![7], true, vec![80, 443]);
        ctx.cancel.cancel();
        let start = Instant::now();
        let value = PingFetcher.fetch(IpAddr::from([127, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "la cancellazione deve terminare subito"
        );
    }
}
