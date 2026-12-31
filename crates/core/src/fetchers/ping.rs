use crate::{
    config::ScanConfig,
    fetcher::{Fetcher, ScanContext},
    i18n::{ERROR_FD_EXHAUSTED, ERROR_RESOURCES_EXHAUSTED},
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

use super::arp_table::{arp_table_for, ArpTable};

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
    ///
    /// Gli host che non rispondono al primo tentativo vengono ritentati fino
    /// a `retries` volte con una finestra piu larga (`retry_timeout_ms`):
    /// i dispositivi in standby rispondono in modo intermittente con un
    /// ritardo di circa 2 secondi. Il primo tentativo usa `timeout_ms`, gli
    /// extra `max(retry_timeout_ms, timeout_ms)`. Ci si ferma al primo
    /// Alive (vivo) o al primo Error (risorse esaurite: niente ritentativi);
    /// Dead porta al tentativo successivo. Alla cancellazione del token si
    /// ritorna Dead subito, anche tra due tentativi.
    ///
    /// Dopo ogni tentativo senza risposta, se `arp_detect` e attivo
    /// (default), la tabella ARP viene consultata: un IP con voce completa
    /// e un host presente anche se ICMP e TCP sono scartati (PC Windows,
    /// TV, telefoni in standby) e viene segnato Alive. Tabella vuota o
    /// illeggibile (macOS 27 senza Developer ID) = nessuna voce
    /// riconosciuta, nessun errore.
    async fn fetch(&self, ip: IpAddr, ctx: &ScanContext) -> FetchValue {
        run_detection(&RealProbe, ip, ctx).await
    }
}

/// Internal abstraction for a single probe attempt ("try the host once with
/// this timeout window"). It lets the tests inject a fake probe and verify
/// the detection loop without touching the network (T8.2). The production
/// implementation is `RealProbe`, which uses the same `probe_once`/ICMP/TCP
/// as before.
#[async_trait]
trait HostProbe: Send + Sync {
    /// One probe attempt with the given timeout window.
    async fn probe(&self, ipv4: Ipv4Addr, ctx: &ScanContext, timeout: Duration) -> FetchValue;
}

/// Real probe used in production: ICMP ping and TCP probes via `probe_once`.
struct RealProbe;

#[async_trait]
impl HostProbe for RealProbe {
    async fn probe(&self, ipv4: Ipv4Addr, ctx: &ScanContext, timeout: Duration) -> FetchValue {
        probe_once(ipv4, ctx, timeout).await
    }
}

/// Detection loop: attempts, timeout windows, cancellation and the ARP check.
/// `PingFetcher::fetch` runs it with the real probe; the tests run it with a
/// fake probe to verify the loop logic (retries, windows, cancellation, ARP)
/// without the network.
async fn run_detection<P: HostProbe>(probe: &P, ip: IpAddr, ctx: &ScanContext) -> FetchValue {
    let IpAddr::V4(ipv4) = ip else {
        return FetchValue::Dead;
    };
    let mut attempt = 0;
    loop {
        // Cancellazione gia richiesta: non si avviano altri tentativi.
        if ctx.cancel.is_cancelled() {
            return FetchValue::Dead;
        }
        let timeout = Duration::from_millis(attempt_timeout(attempt, &ctx.config).max(1));
        // Istante di inizio del tentativo: base dell'attesa di
        // assestamento della tabella ARP e del rtt segnalato.
        let probed_at = Instant::now();
        // Il select sul token copre anche la pausa tra due tentativi:
        // alla cancellazione si ritorna Dead senza attendere la finestra.
        let value = tokio::select! {
            value = probe.probe(ipv4, ctx, timeout) => value,
            _ = ctx.cancel.cancelled() => return FetchValue::Dead,
        };
        match value {
            // Alive ed Error terminano il ciclo: su risorse esaurite
            // (Error) non si ritenta. Dead porta al tentativo successivo,
            // ma prima la tabella ARP puo confermare che l'host e
            // presente (T6.11b): un IP con voce completa e occupato
            // anche se ICMP e TCP sono scartati.
            FetchValue::Dead => {
                if ctx.config.arp_detect
                    && arp_table_for(probed_at, ctx)
                        .await
                        .is_some_and(|table| arp_hit(&table, ipv4))
                {
                    return FetchValue::Alive {
                        rtt_ms: elapsed_ms(probed_at),
                    };
                }
            }
            other => return other,
        }
        if attempt >= ctx.config.retries {
            return FetchValue::Dead;
        }
        attempt += 1;
    }
}

/// Finestra temporale del tentativo indicato: il primo tentativo (attempt 0)
/// usa `timeout_ms`, i tentativi extra usano `retry_timeout_ms`, mai piu
/// stretti di `timeout_ms`. Funzione pura, testabile.
fn attempt_timeout(attempt: u32, cfg: &ScanConfig) -> u64 {
    if attempt == 0 {
        cfg.timeout_ms
    } else {
        cfg.retry_timeout_ms.max(cfg.timeout_ms)
    }
}

/// True se la tabella ARP ha una voce completa per `ip`: l'host e presente
/// anche se ICMP e TCP sono scartati. Funzione pura, testabile.
fn arp_hit(table: &ArpTable, ip: Ipv4Addr) -> bool {
    table.contains(ip)
}

/// Un singolo tentativo di rilevamento con la finestra indicata: ping ICMP e
/// sonde TCP in parallelo (se `tcp_probe` e attivo), oppure ICMP con fallback
/// TCP sulle porte configurate. Restituisce lo stesso FetchValue che il
/// fetcher restituiva prima dei tentativi ripetuti.
async fn probe_once(ipv4: Ipv4Addr, ctx: &ScanContext, timeout: Duration) -> FetchValue {
    if ctx.config.tcp_probe {
        return fetch_parallel(ipv4, ctx, timeout).await;
    }
    match icmp_probe(ipv4, ctx, timeout).await {
        ProbeOutcome::Alive(rtt_ms) => FetchValue::Alive { rtt_ms },
        ProbeOutcome::TimedOut => FetchValue::Dead,
        ProbeOutcome::SocketUnavailable => tcp_fallback(ipv4, ctx, timeout).await,
        ProbeOutcome::ResourceExhausted => FetchValue::Error(ERROR_RESOURCES_EXHAUSTED.to_string()),
    }
}

/// Esegue il ping ICMP e le sonde TCP in parallelo: si ritorna appena uno
/// dei due riporta Alive (prendendo il suo rtt), altrimenti si attende la
/// fine di entrambi. Rispetta ctx.cancel: alla cancellazione entrambe le
/// sonde terminano subito e il risultato e Dead.
async fn fetch_parallel(ipv4: Ipv4Addr, ctx: &ScanContext, timeout: Duration) -> FetchValue {
    let icmp_fut = icmp_probe(ipv4, ctx, timeout);
    let tcp_fut = tcp_probe(ipv4, ctx, timeout);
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
        return FetchValue::Error(ERROR_RESOURCES_EXHAUSTED.to_string());
    }
    if tcp.fd_exhausted {
        return FetchValue::Error(ERROR_FD_EXHAUSTED.to_string());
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
/// (JoinSet), ciascuna con il timeout indicato. Una connessione riuscita o
/// rifiutata ("connection refused") indica un host vivo: alla prima risposta
/// le sonde rimanenti vengono interrotte. Rispetta ctx.cancel e non va mai
/// in panic.
async fn tcp_probe(ipv4: Ipv4Addr, ctx: &ScanContext, timeout: Duration) -> TcpProbeOutcome {
    // Cancellazione gia richiesta: non si avviano sonde.
    if ctx.cancel.is_cancelled() {
        return TcpProbeOutcome::default();
    }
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

/// Prova ICMP dentro spawn_blocking (syscall bloccanti), con il timeout
/// indicato e rispetto del CancellationToken: alla cancellazione si ritorna
/// subito TimedOut.
async fn icmp_probe(ipv4: Ipv4Addr, ctx: &ScanContext, timeout: Duration) -> ProbeOutcome {
    let cancel = ctx.cancel.clone();
    let probe = tokio::task::spawn_blocking(move || icmp::icmp_ping(ipv4, timeout));
    tokio::select! {
        joined = probe => joined.unwrap_or(ProbeOutcome::TimedOut),
        _ = cancel.cancelled() => ProbeOutcome::TimedOut,
    }
}

/// Fallback TCP: tenta la connect sulle porte configurate. Una connessione
/// riuscita o rifiutata ("connection refused") indica un host vivo; ogni
/// tentativo rispetta il timeout indicato e il CancellationToken. Se la
/// connect fallisce per file descriptor esauriti il risultato non e
/// affidabile: si ritorna Error invece di Dead.
async fn tcp_fallback(ipv4: Ipv4Addr, ctx: &ScanContext, timeout: Duration) -> FetchValue {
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
                return FetchValue::Error(ERROR_FD_EXHAUSTED.to_string());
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
    use crate::fetchers::arp_table::unique_arp_file;
    use async_trait::async_trait;
    use std::net::Ipv6Addr;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use tokio_util::sync::CancellationToken;

    /// Timeout per i test che aspettano un rifiuto di connessione: su
    /// Windows il rifiuto arriva dopo circa 2 s (ritrasmissione del SYN).
    const REFUSED_TIMEOUT_MS: u64 = if cfg!(windows) { 5000 } else { 1000 };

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

    /// Behavior of the fake probe on each call.
    enum FakeBehavior {
        /// Return this value immediately on every call.
        Immediate(FetchValue),
        /// Return `FetchValue::Dead` on the first call, then stay pending.
        DeadThenPending,
    }

    /// Fake probe for tests: records the timeout windows it receives and
    /// never sleeps. Used to verify the `PingFetcher::fetch` loop logic
    /// (attempts, windows, cancellation, ARP) without the network (T8.2).
    struct FakeProbe {
        windows: Arc<Mutex<Vec<Duration>>>,
        behavior: FakeBehavior,
    }

    impl FakeProbe {
        /// Fake probe that records windows and returns `outcome` immediately.
        fn returning(outcome: FetchValue) -> (Arc<Mutex<Vec<Duration>>>, Self) {
            let windows = Arc::new(Mutex::new(Vec::new()));
            (
                Arc::clone(&windows),
                Self {
                    windows: Arc::clone(&windows),
                    behavior: FakeBehavior::Immediate(outcome),
                },
            )
        }

        /// Fake probe that returns `FetchValue::Dead` on the first call and
        /// stays pending on every subsequent call.
        fn dead_then_pending() -> (Arc<Mutex<Vec<Duration>>>, Self) {
            let windows = Arc::new(Mutex::new(Vec::new()));
            (
                Arc::clone(&windows),
                Self {
                    windows: Arc::clone(&windows),
                    behavior: FakeBehavior::DeadThenPending,
                },
            )
        }
    }

    #[async_trait]
    impl HostProbe for FakeProbe {
        async fn probe(
            &self,
            _ipv4: Ipv4Addr,
            _ctx: &ScanContext,
            timeout: Duration,
        ) -> FetchValue {
            let call = {
                let mut windows = self.windows.lock().unwrap();
                windows.push(timeout);
                windows.len()
            };
            match &self.behavior {
                FakeBehavior::Immediate(value) => value.clone(),
                FakeBehavior::DeadThenPending if call == 1 => FetchValue::Dead,
                FakeBehavior::DeadThenPending => std::future::pending::<FetchValue>().await,
            }
        }
    }

    /// Context for the fake-probe tests: ARP detection off so the loop does
    /// not read the system ARP table (the probe is fake, the network is not
    /// involved). The detection fields (tcp_probe, probe_ports) and the target
    /// IP are irrelevant because the probe is fake.
    fn context_fake(timeout_ms: u64, retries: u32, retry_timeout_ms: u64) -> ScanContext {
        ScanContext {
            config: ScanConfig {
                timeout_ms,
                retries,
                retry_timeout_ms,
                ports: vec![7],
                probe_ports: vec![80],
                arp_detect: false,
                ..ScanConfig::default()
            },
            cancel: CancellationToken::new(),
        }
    }

    #[tokio::test]
    async fn localhost_risponde_alive() {
        let ctx = context(1000, vec![7]);
        let value = PingFetcher.fetch(IpAddr::from([127, 0, 0, 1]), &ctx).await;
        assert!(matches!(value, FetchValue::Alive { .. }));
    }

    /// An unroutable host (simulated by the fake probe returning Dead) is
    /// reported Dead after a single attempt: the probe is called once with the
    /// configured timeout window. `retries: 0` pins the single-attempt
    /// behaviour; the retry windows are covered by retries_zero/retries_uno.
    /// The fake probe keeps the test free from the network (T8.2); the real
    /// ICMP/TCP path is covered by the ignored test
    /// `unroutable_host_is_dead_with_real_probe`.
    #[tokio::test]
    async fn host_non_instradabile_morte_entro_timeout() {
        let ctx = context_fake(300, 0, 3000);
        let (windows, probe) = FakeProbe::returning(FetchValue::Dead);
        let value = run_detection(&probe, IpAddr::from([10, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
        let recorded = windows.lock().unwrap();
        assert_eq!(recorded.len(), 1, "un solo tentativo");
        assert_eq!(
            recorded[0],
            Duration::from_millis(300),
            "finestra = timeout_ms"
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
        // Su Windows il rifiuto arriva dopo circa 2 s (il SYN viene
        // ritrasmesso dopo l'RST): il timeout e piu largo (REFUSED_TIMEOUT_MS).
        let ctx = context(REFUSED_TIMEOUT_MS, vec![7]);
        let value = tcp_fallback(
            Ipv4Addr::LOCALHOST,
            &ctx,
            Duration::from_millis(REFUSED_TIMEOUT_MS),
        )
        .await;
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
    /// Su Windows il rifiuto arriva dopo circa 2 s (il SYN viene ritrasmesso
    /// dopo l'RST): il timeout e piu largo (REFUSED_TIMEOUT_MS).
    #[tokio::test]
    async fn sonda_tcp_porta_chiusa_rifiutata_conta_come_vivo() {
        // Bind e rilascio immediato: la porta resta chiusa, la connect e
        // rifiutata ("connection refused" = host vivo).
        let port = {
            let (listener, port) = open_listener();
            drop(listener);
            port
        };
        let ctx = context_with_probe(REFUSED_TIMEOUT_MS, vec![7], true, vec![port]);
        let outcome = tcp_probe(
            Ipv4Addr::LOCALHOST,
            &ctx,
            Duration::from_millis(REFUSED_TIMEOUT_MS),
        )
        .await;
        assert!(
            outcome.alive.is_some(),
            "connessione rifiutata deve contare come vivo"
        );
    }

    /// Unroutable host with tcp_probe on (simulated by the fake probe): Dead
    /// after a single attempt. The fake probe ignores tcp_probe/probe_ports;
    /// the real TCP probe path is covered by the loopback tests and by the
    /// ignored test `unroutable_host_is_dead_with_real_probe`.
    #[tokio::test]
    async fn host_non_instradabile_con_tcp_probe_morte_entro_timeout() {
        let ctx = context_fake(300, 0, 3000);
        let (windows, probe) = FakeProbe::returning(FetchValue::Dead);
        let value = run_detection(&probe, IpAddr::from([10, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
        let recorded = windows.lock().unwrap();
        assert_eq!(recorded.len(), 1, "un solo tentativo");
    }

    /// tcp_probe off and no answer (simulated by the fake probe): Dead. The
    /// fake probe ignores tcp_probe; the point is the loop returning Dead when
    /// the probe does not answer.
    #[tokio::test]
    async fn senza_tcp_probe_icmp_senza_risposta_morte() {
        let ctx = ScanContext {
            config: ScanConfig {
                timeout_ms: 300,
                ports: vec![7],
                tcp_probe: false,
                probe_ports: vec![80],
                retries: 2,
                arp_detect: false,
                ..ScanConfig::default()
            },
            cancel: CancellationToken::new(),
        };
        let (_windows, probe) = FakeProbe::returning(FetchValue::Dead);
        let value = run_detection(&probe, IpAddr::from([10, 0, 0, 1]), &ctx).await;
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

    // ---- Tentativi ripetuti per gli host in standby ----

    /// Contesto con i campi dei tentativi extra impostati esplicitamente.
    fn context_retries(timeout_ms: u64, retries: u32, retry_timeout_ms: u64) -> ScanContext {
        ScanContext {
            config: ScanConfig {
                timeout_ms,
                retries,
                retry_timeout_ms,
                ports: vec![7],
                probe_ports: vec![80],
                ..ScanConfig::default()
            },
            cancel: CancellationToken::new(),
        }
    }

    /// attempt_timeout: il primo tentativo usa timeout_ms, i tentativi extra
    /// usano retry_timeout_ms (mai piu stretti di timeout_ms).
    #[test]
    fn attempt_timeout_regola() {
        let cfg = ScanConfig::default();
        assert_eq!(attempt_timeout(0, &cfg), cfg.timeout_ms, "primo tentativo");
        assert_eq!(attempt_timeout(1, &cfg), 3000, "primo tentativo extra");
        assert_eq!(attempt_timeout(2, &cfg), 3000, "secondo tentativo extra");
        // Finestra extra piu stretta del timeout: non viene ridotta.
        let cfg = ScanConfig {
            timeout_ms: 5000,
            retry_timeout_ms: 1000,
            ..ScanConfig::default()
        };
        assert_eq!(attempt_timeout(1, &cfg), 5000);
    }

    /// retries = 0: unchanged behaviour, a single attempt. The fake probe is
    /// called exactly once with the configured window; no real time is
    /// measured (T8.2).
    #[tokio::test]
    async fn retries_zero_comportamento_invariato() {
        let ctx = context_fake(200, 0, 3000);
        let (windows, probe) = FakeProbe::returning(FetchValue::Dead);
        let value = run_detection(&probe, IpAddr::from([10, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
        let recorded = windows.lock().unwrap();
        assert_eq!(recorded.len(), 1, "un solo tentativo");
        assert_eq!(
            recorded[0],
            Duration::from_millis(200),
            "finestra = timeout_ms"
        );
    }

    /// retries = 1, timeout 100, retry_timeout 300: the two attempts run one
    /// after the other. The fake probe is called twice and the second window
    /// is max(retry_timeout_ms, timeout_ms); no real time is measured (T8.2).
    #[tokio::test]
    async fn retries_uno_tentativo_extra_piu_largo() {
        let ctx = context_fake(100, 1, 300);
        let (windows, probe) = FakeProbe::returning(FetchValue::Dead);
        let value = run_detection(&probe, IpAddr::from([10, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
        let recorded = windows.lock().unwrap();
        assert_eq!(recorded.len(), 2, "primo e tentativo extra");
        assert_eq!(recorded[0], Duration::from_millis(100), "prima finestra");
        assert_eq!(
            recorded[1],
            Duration::from_millis(300),
            "seconda finestra = max(retry_timeout_ms, timeout_ms)"
        );
    }

    /// Cancellation during the second attempt (wide window): Dead immediately,
    /// without waiting for the end of the window. `arp_detect` is off so the
    /// loop reaches the second attempt directly after the first Dead; the fake
    /// probe stays pending on the second call, so only the cancellation can
    /// end the loop. The 5 s limit is a safety net against hangs, not a
    /// measurement (T8.2).
    #[tokio::test]
    async fn cancellazione_durante_secondo_tentativo_morte_subito() {
        let ctx = context_fake(100, 1, 5000);
        let (windows, probe) = FakeProbe::dead_then_pending();
        let cancel = ctx.cancel.clone();
        let waiter_windows = Arc::clone(&windows);
        tokio::spawn(async move {
            // Wait for the second attempt to start (second window recorded),
            // then cancel: the loop's select on the token must return Dead.
            while waiter_windows.lock().unwrap().len() < 2 {
                tokio::task::yield_now().await;
            }
            cancel.cancel();
        });
        let value = tokio::time::timeout(
            Duration::from_secs(5),
            run_detection(&probe, IpAddr::from([10, 0, 0, 1]), &ctx),
        )
        .await
        .expect("il test non deve bloccarsi");
        assert_eq!(value, FetchValue::Dead);
        let recorded = windows.lock().unwrap();
        assert_eq!(recorded.len(), 2, "primo e secondo tentativo");
        assert_eq!(
            recorded[1],
            Duration::from_millis(5000),
            "seconda finestra = max(retry_timeout_ms, timeout_ms)"
        );
    }

    // ---- Tabella ARP come segnale di host presente (T6.11b) ----

    /// Contesto per i test con file ARP: un solo tentativo, timeout breve,
    /// rilevamento TCP disattivato (l'host non deve rispondere).
    fn context_arp_file(
        timeout_ms: u64,
        arp_detect: bool,
        arp_file: Option<PathBuf>,
    ) -> ScanContext {
        ScanContext {
            config: ScanConfig {
                timeout_ms,
                ports: vec![7],
                retries: 0,
                tcp_probe: false,
                arp_detect,
                arp_file,
                ..ScanConfig::default()
            },
            cancel: CancellationToken::new(),
        }
    }

    /// b. arp_hit su una tabella BSD con MAC inventati: solo gli IP con
    /// voce completa sono riconosciuti.
    #[test]
    fn arp_hit_con_tabella_bsd() {
        let table = ArpTable::parse_bsd(
            "? (192.0.2.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n\
             ? (192.0.2.2) at (incomplete) on en0 ifscope [ethernet]\n",
        );
        assert!(arp_hit(&table, Ipv4Addr::new(192, 0, 2, 1)));
        assert!(
            !arp_hit(&table, Ipv4Addr::new(192, 0, 2, 2)),
            "incomplete non conta"
        );
        assert!(
            !arp_hit(&table, Ipv4Addr::new(192, 0, 2, 3)),
            "assente non conta"
        );
    }

    /// Complete ARP entry in the file: the host is Alive even though the fake
    /// probe returns Dead, so Alive can come only from the ARP table (this is
    /// the point of the test). The target IP is inert data (the probe is fake
    /// and the table comes from the file), outside the documentation ranges.
    #[tokio::test]
    async fn arp_file_con_voce_completa_alive() {
        let path = unique_arp_file("hit");
        std::fs::write(
            &path,
            "? (10.0.0.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n",
        )
        .expect("scrittura file ARP");
        let ctx = context_arp_file(200, true, Some(path.clone()));
        let (_windows, probe) = FakeProbe::returning(FetchValue::Dead);
        let value = run_detection(&probe, IpAddr::from([10, 0, 0, 1]), &ctx).await;
        assert!(
            matches!(value, FetchValue::Alive { .. }),
            "voce ARP completa deve dare Alive: {value:?}"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// Same ARP file entry but with arp_detect off: Dead, because the table
    /// is not consulted at all. The fake probe returns Dead, so the only way
    /// to get Alive would be the ARP table.
    #[tokio::test]
    async fn arp_file_con_arp_detect_disattivato_dead() {
        let path = unique_arp_file("off");
        std::fs::write(
            &path,
            "? (10.0.0.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n",
        )
        .expect("scrittura file ARP");
        let ctx = context_arp_file(200, false, Some(path.clone()));
        let (_windows, probe) = FakeProbe::returning(FetchValue::Dead);
        let value = run_detection(&probe, IpAddr::from([10, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
        let _ = std::fs::remove_file(&path);
    }

    /// Empty ARP file: no entry, Dead without errors.
    #[tokio::test]
    async fn arp_file_vuoto_dead() {
        let path = unique_arp_file("empty");
        std::fs::write(&path, "").expect("scrittura file ARP");
        let ctx = context_arp_file(200, true, Some(path.clone()));
        let (_windows, probe) = FakeProbe::returning(FetchValue::Dead);
        let value = run_detection(&probe, IpAddr::from([10, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
        let _ = std::fs::remove_file(&path);
    }

    /// Cancellation during the ARP settle wait: Dead immediately, without
    /// waiting for the settle window or reading the table. The fake probe
    /// returns Dead on the first call, so the loop reaches the ARP check
    /// (arp_detect on, no arp_file: it waits for ARP_SETTLE). The waiter
    /// cancels as soon as the first probe is recorded, well inside the settle
    /// window. The 5 s limit is a safety net against hangs, not a measurement
    /// (T8.2).
    #[tokio::test]
    async fn cancellazione_durante_attesa_arp_morte_subito() {
        // Reserved address (240.0.0.0/4): it can never appear in the system
        // ARP table, so the result stays Dead even in the (unexpected) case
        // that the settle wait were not interrupted in time.
        let ctx = context_retries(100, 1, 5000);
        let (windows, probe) = FakeProbe::dead_then_pending();
        let cancel = ctx.cancel.clone();
        let waiter_windows = Arc::clone(&windows);
        tokio::spawn(async move {
            // Wait for the first attempt to be recorded, then cancel while the
            // loop is waiting for ARP_SETTLE.
            while waiter_windows.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
            cancel.cancel();
        });
        let value = tokio::time::timeout(
            Duration::from_secs(5),
            run_detection(&probe, IpAddr::from([240, 0, 0, 1]), &ctx),
        )
        .await
        .expect("il test non deve bloccarsi");
        assert_eq!(value, FetchValue::Dead);
        assert!(
            !windows.lock().unwrap().is_empty(),
            "il primo tentativo deve essere stato eseguito"
        );
    }

    // ---- Real probe against an unroutable address (ignored by default) ----

    /// Real probe against 192.0.2.1 (RFC 5737, documentation range): Dead when
    /// the address is truly unroutable. Ignored by default because a VPN can
    /// route the range and make the host answer (T8.2). Run it manually on a
    /// network without a VPN to verify the real ICMP/TCP path.
    #[tokio::test]
    #[ignore = "needs a network where 192.0.2.1 is unroutable (no VPN)"]
    async fn unroutable_host_is_dead_with_real_probe() {
        let ctx = ScanContext {
            config: ScanConfig {
                timeout_ms: 300,
                ports: vec![7],
                retries: 0,
                ..ScanConfig::default()
            },
            cancel: CancellationToken::new(),
        };
        let value = PingFetcher.fetch(IpAddr::from([192, 0, 2, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
    }
}
