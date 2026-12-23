use crate::{
    config::ScanConfig,
    fetcher::{Fetcher, ScanContext},
    limits,
    result::FetchValue,
};
use async_trait::async_trait;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

// Modulo a basso livello per il ping ICMP:
// puntare a fetchers/icmp.rs senza toccare fetchers/mod.rs.
#[path = "icmp.rs"]
mod icmp;
use icmp::ProbeOutcome;

use super::arp_table::{read_system_table, ArpTable};

/// Tempo concesso alla risposta ARP di arrivare dopo la sonda: prima di
/// leggere la tabella di sistema si attende che sia passato questo
/// intervallo dall'inizio del tentativo.
const ARP_SETTLE: Duration = Duration::from_millis(300);

/// Intervallo minimo tra due letture della tabella ARP di sistema: non si
/// rilegge piu spesso di questo.
const ARP_MIN_REFRESH: Duration = Duration::from_millis(250);

/// Timeout della lettura della tabella ARP di sistema.
const ARP_READ_TIMEOUT: Duration = Duration::from_secs(2);

/// Istantanea della tabella ARP: quando e stata letta e la tabella stessa.
struct Snapshot {
    taken_at: Instant,
    table: Arc<ArpTable>,
}

/// Tabella ARP condivisa tra tutti i PingFetcher del processo: letta dal
/// sistema al massimo ogni ARP_MIN_REFRESH (vedi T6.11b).
static ARP_CACHE: tokio::sync::Mutex<Option<Snapshot>> = tokio::sync::Mutex::const_new(None);

/// Cache separata del file indicato da `arp_file`: il file viene letto una
/// sola volta per processo e per percorso.
static ARP_FILE_CACHE: tokio::sync::Mutex<Option<(PathBuf, Arc<ArpTable>)>> =
    tokio::sync::Mutex::const_new(None);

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
                value = probe_once(ipv4, ctx, timeout) => value,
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

/// True se lo snapshot ARP preso in `taken_at` puo essere riutilizzato per
/// il tentativo iniziato in `probed_at`: e stato preso dopo la finestra di
/// assestamento (`taken_at >= probed_at + ARP_SETTLE`) oppure e stato
/// preso da poco (`now - taken_at < ARP_MIN_REFRESH`, per non rileggere la
/// tabella piu spesso). Funzione pura, testabile.
fn snapshot_is_reusable(taken_at: Instant, probed_at: Instant, now: Instant) -> bool {
    taken_at >= probed_at + ARP_SETTLE || now - taken_at < ARP_MIN_REFRESH
}

/// True se la tabella ARP ha una voce completa per `ip`: l'host e presente
/// anche se ICMP e TCP sono scartati. Funzione pura, testabile.
fn arp_hit(table: &ArpTable, ip: Ipv4Addr) -> bool {
    table.contains(ip)
}

/// True se il contenuto di un file ARP e nel formato Linux
/// (`/proc/net/arp`): la prima riga non vuota inizia con "IP address".
/// Altrimenti si usa il formato BSD di `arp -an`. Funzione pura, testabile.
fn is_linux_arp_file(content: &str) -> bool {
    content
        .lines()
        .find(|line| !line.trim().is_empty())
        .is_some_and(|line| line.starts_with("IP address"))
}

/// Tabella ARP da usare per il riconoscimento degli host: da `arp_file`
/// se indicato (letto una sola volta per percorso), altrimenti dalla
/// tabella di sistema, dopo aver atteso ARP_SETTLE dall'inizio del
/// tentativo per dare tempo alla risposta ARP di arrivare. Rispetta
/// ctx.cancel: alla cancellazione ritorna None. Ritorna None anche se la
/// lettura fallisce: tabella vuota o illeggibile = nessuna voce
/// riconosciuta, nessun errore (vedi macOS 27 senza Developer ID).
async fn arp_table_for(probed_at: Instant, ctx: &ScanContext) -> Option<Arc<ArpTable>> {
    if let Some(path) = &ctx.config.arp_file {
        return arp_table_from_file(path).await;
    }
    let deadline = tokio::time::Instant::from_std(probed_at + ARP_SETTLE);
    tokio::select! {
        _ = tokio::time::sleep_until(deadline) => {}
        _ = ctx.cancel.cancelled() => return None,
    }
    let mut guard = ARP_CACHE.lock().await;
    let now = Instant::now();
    if let Some(snapshot) = guard.as_ref() {
        if snapshot_is_reusable(snapshot.taken_at, probed_at, now) {
            return Some(Arc::clone(&snapshot.table));
        }
    }
    match read_system_table(ARP_READ_TIMEOUT).await {
        Some(table) => {
            let table = Arc::new(table);
            *guard = Some(Snapshot {
                taken_at: Instant::now(),
                table: Arc::clone(&table),
            });
            Some(table)
        }
        None => None,
    }
}

/// Tabella ARP letta da un file (formato BSD `arp -an` o Linux
/// `/proc/net/arp`, riconosciuto da `is_linux_arp_file`). Il file viene
/// letto una sola volta per percorso; gli errori di lettura producono
/// None con un log debug (nessun panic).
async fn arp_table_from_file(path: &Path) -> Option<Arc<ArpTable>> {
    {
        let guard = ARP_FILE_CACHE.lock().await;
        if let Some((cached_path, table)) = guard.as_ref() {
            if cached_path == path {
                return Some(Arc::clone(table));
            }
        }
    }
    let content =
        match tokio::time::timeout(ARP_READ_TIMEOUT, tokio::fs::read_to_string(path)).await {
            Ok(Ok(content)) => content,
            Ok(Err(err)) => {
                tracing::debug!("lettura del file ARP {} fallita: {err}", path.display());
                return None;
            }
            Err(_) => {
                tracing::debug!("timeout durante la lettura del file ARP {}", path.display());
                return None;
            }
        };
    let table = if is_linux_arp_file(&content) {
        ArpTable::parse_linux(&content)
    } else {
        ArpTable::parse_bsd(&content)
    };
    let table = Arc::new(table);
    let mut guard = ARP_FILE_CACHE.lock().await;
    *guard = Some((path.to_path_buf(), Arc::clone(&table)));
    Some(table)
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
        ProbeOutcome::ResourceExhausted => {
            FetchValue::Error("risorse di sistema esaurite".to_string())
        }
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
        // retries: 0 perche il test fissa il comportamento a singolo
        // tentativo (quello di prima dei tentativi ripetuti di T6.7b); con i
        // default (retries: 2) la morte richiede fino a timeout + 2 x
        // retry_timeout. Il comportamento con i default e coperto dai test
        // retries_zero/retries_uno in fondo al modulo.
        let ctx = ScanContext {
            config: ScanConfig {
                timeout_ms: 300,
                ports: vec![7],
                retries: 0,
                ..ScanConfig::default()
            },
            cancel: CancellationToken::new(),
        };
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
        let value = tcp_fallback(Ipv4Addr::LOCALHOST, &ctx, Duration::from_millis(1000)).await;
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
        let outcome = tcp_probe(Ipv4Addr::LOCALHOST, &ctx, Duration::from_millis(1000)).await;
        assert!(
            outcome.alive.is_some(),
            "connessione rifiutata deve contare come vivo"
        );
    }

    /// c. Host non instradabile (192.0.2.1, RFC 5737) con tcp_probe attivo:
    /// ICMP e sonde TCP non rispondono, morte entro il timeout. retries: 0
    /// perche il test fissa il comportamento a singolo tentativo (vedi il
    /// commento in host_non_instradabile_morte_entro_timeout).
    #[tokio::test]
    async fn host_non_instradabile_con_tcp_probe_morte_entro_timeout() {
        let ctx = ScanContext {
            config: ScanConfig {
                timeout_ms: 300,
                ports: vec![7],
                tcp_probe: true,
                probe_ports: ScanConfig::default().probe_ports,
                retries: 0,
                ..ScanConfig::default()
            },
            cancel: CancellationToken::new(),
        };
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

    /// retries = 0: comportamento identico a prima, un solo tentativo.
    /// 192.0.2.1 (RFC 5737) con timeout 200 ms: Dead entro 1 s.
    #[tokio::test]
    async fn retries_zero_comportamento_invariato() {
        let ctx = context_retries(200, 0, 3000);
        let start = Instant::now();
        let value = PingFetcher.fetch(IpAddr::from([192, 0, 2, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "un solo tentativo: deve terminare subito dopo il timeout"
        );
    }

    /// retries = 1, timeout 100, retry_timeout 300: i due tentativi si
    /// susseguono (circa 400 ms in tutto) e in ogni caso si termina entro 2 s.
    #[tokio::test]
    async fn retries_uno_tentativo_extra_piu_largo() {
        let ctx = context_retries(100, 1, 300);
        let start = Instant::now();
        let value = PingFetcher.fetch(IpAddr::from([192, 0, 2, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(250),
            "il tentativo extra deve essere eseguito: {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(2), "entro 2 s: {elapsed:?}");
    }

    /// Cancellazione durante il secondo tentativo (finestra larga): Dead
    /// subito, senza attendere la fine della finestra.
    #[tokio::test]
    async fn cancellazione_durante_secondo_tentativo_morte_subito() {
        let ctx = context_retries(100, 1, 5000);
        let cancel = ctx.cancel.clone();
        tokio::spawn(async move {
            // Il primo tentativo (100 ms) e gia finito: la cancellazione
            // arriva durante il secondo, la cui finestra dura 5 s.
            tokio::time::sleep(Duration::from_millis(200)).await;
            cancel.cancel();
        });
        let start = Instant::now();
        let value = PingFetcher.fetch(IpAddr::from([192, 0, 2, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "la cancellazione deve terminare subito: {:?}",
            start.elapsed()
        );
    }

    // ---- Tabella ARP come segnale di host presente (T6.11b) ----

    /// Percorso unico per un file temporaneo ARP: i test non devono
    /// condividersi la cache per percorso ne tra loro ne tra esecuzioni.
    fn unique_arp_file(tag: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pid = std::process::id();
        std::env::temp_dir().join(format!("netward-arp-{tag}-{pid}-{n}.arp"))
    }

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

    /// a. snapshot_is_reusable: la regola delle due condizioni.
    #[test]
    fn snapshot_is_reusable_regola() {
        let probed_at = Instant::now();
        // Presa dopo la finestra di assestamento: riutilizzabile anche se
        // non e "recente" rispetto ad ARP_MIN_REFRESH.
        let taken_late = probed_at + ARP_SETTLE;
        assert!(snapshot_is_reusable(
            taken_late,
            probed_at,
            probed_at + Duration::from_secs(10)
        ));
        // Presa prima della finestra ma da poco (sotto ARP_MIN_REFRESH):
        // riutilizzabile per non rileggere la tabella.
        let taken_fresh = probed_at + Duration::from_millis(100);
        assert!(snapshot_is_reusable(
            taken_fresh,
            probed_at,
            probed_at + Duration::from_millis(200)
        ));
        // Presa prima della finestra e non piu recente di ARP_MIN_REFRESH:
        // non riutilizzabile.
        let taken_old = probed_at + Duration::from_millis(50);
        assert!(!snapshot_is_reusable(
            taken_old,
            probed_at,
            probed_at + Duration::from_millis(1000)
        ));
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

    /// is_linux_arp_file riconosce il formato /proc/net/arp dalla prima
    /// riga non vuota: le righe vuote sono saltate, ma una riga di
    /// commento prima dell'intestazione rende il file formato BSD.
    #[test]
    fn is_linux_arp_file_riconosce_il_formato_linux() {
        assert!(is_linux_arp_file(
            "IP address       HW type     Flags       HW address            Mask     Device\n"
        ));
        assert!(is_linux_arp_file("\n\nIP address  HW type\n"));
        assert!(!is_linux_arp_file("# commento\nIP address  HW type\n"));
        assert!(!is_linux_arp_file("? (192.0.2.1) at 2:0:0:0:0:1 on en0\n"));
        assert!(!is_linux_arp_file(""));
    }

    /// c. Voce ARP completa nel file indicato: l'host risulta Alive anche
    /// se ICMP e TCP non rispondono (192.0.2.1, RFC 5737).
    #[tokio::test]
    async fn arp_file_con_voce_completa_alive() {
        let path = unique_arp_file("hit");
        std::fs::write(
            &path,
            "? (192.0.2.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n",
        )
        .expect("scrittura file ARP");
        let ctx = context_arp_file(200, true, Some(path.clone()));
        let start = Instant::now();
        let value = PingFetcher.fetch(IpAddr::from([192, 0, 2, 1]), &ctx).await;
        assert!(
            matches!(value, FetchValue::Alive { .. }),
            "voce ARP completa deve dare Alive: {value:?}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "deve terminare entro 2 s"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// c. Stesso IP con arp_detect disattivato: Dead (la tabella non viene
    /// consultata).
    #[tokio::test]
    async fn arp_file_con_arp_detect_disattivato_dead() {
        let path = unique_arp_file("off");
        std::fs::write(
            &path,
            "? (192.0.2.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n",
        )
        .expect("scrittura file ARP");
        let ctx = context_arp_file(200, false, Some(path.clone()));
        let value = PingFetcher.fetch(IpAddr::from([192, 0, 2, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
        let _ = std::fs::remove_file(&path);
    }

    /// c. File ARP vuoto: nessuna voce, Dead senza errori.
    #[tokio::test]
    async fn arp_file_vuoto_dead() {
        let path = unique_arp_file("empty");
        std::fs::write(&path, "").expect("scrittura file ARP");
        let ctx = context_arp_file(200, true, Some(path.clone()));
        let value = PingFetcher.fetch(IpAddr::from([192, 0, 2, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
        let _ = std::fs::remove_file(&path);
    }

    /// d. Cancellazione durante l'attesa di ARP_SETTLE: Dead subito, senza
    /// attendere la finestra di assestamento ne la lettura della tabella.
    #[tokio::test]
    async fn cancellazione_durante_attesa_arp_morte_subito() {
        let ctx = context_retries(100, 1, 5000);
        let cancel = ctx.cancel.clone();
        tokio::spawn(async move {
            // Il primo tentativo (100 ms) e gia finito: la cancellazione
            // arriva durante l'attesa di ARP_SETTLE (300 ms dall'inizio).
            tokio::time::sleep(Duration::from_millis(200)).await;
            cancel.cancel();
        });
        let start = Instant::now();
        let value = PingFetcher.fetch(IpAddr::from([192, 0, 2, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Dead);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "la cancellazione deve terminare subito: {:?}",
            start.elapsed()
        );
    }
}
