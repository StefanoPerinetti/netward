//! Scansione porte TCP con parallelo limitato.
//!
//! Le connect sono lanciate come task tokio e limitate a MAX_PARALLEL
//! connessioni simultanee per host tramite `tokio::sync::Semaphore`.
//! Se i file descriptor si esauriscono (EMFILE/ENFILE) la connect viene
//! ritentata fino a 3 volte con pausa di 50 ms; se continua a fallire
//! l'intero fetcher ritorna FetchValue::Error, mai una porta "chiusa"
//! non affidabile.

use crate::{
    fetcher::{Fetcher, ScanContext},
    fetchers::port_cache::{PortCache, PortScan},
    i18n::ERROR_FD_EXHAUSTED,
    limits,
    result::FetchValue,
};
use async_trait::async_trait;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::debug;

/// Numero massimo di connessioni TCP simultanee per singolo host.
const MAX_PARALLEL: usize = 32;

/// Tentativi di retry oltre al tentativo iniziale quando la connect fallisce
/// per file descriptor esauriti.
const FD_RETRIES: u8 = 3;

/// Pausa tra un tentativo e il successivo in caso di EMFILE/ENFILE.
const FD_RETRY_DELAY: Duration = Duration::from_millis(50);

/// Esito della classificazione di un errore di connect TCP.
#[derive(Debug, PartialEq, Eq)]
enum ConnectOutcome {
    /// Porta chiusa (o errore non correlato alle risorse): il risultato e
    /// affidabile, la porta non accetta connessioni.
    Closed,
    /// File descriptor esauriti: il risultato non e affidabile, serve retry.
    FdExhausted,
}

/// Classifica un errore di connect: EMFILE/ENFILE sono errori delle nostre
/// risorse (retry), tutto il resto conta come porta chiusa. Funzione pura.
fn classify_connect_error(e: &std::io::Error) -> ConnectOutcome {
    if limits::is_fd_exhausted(e) {
        ConnectOutcome::FdExhausted
    } else {
        ConnectOutcome::Closed
    }
}

/// Esito di una singola prova verso una porta.
#[derive(Debug, PartialEq, Eq)]
enum ProbeResult {
    /// La porta accetta la connessione.
    Open,
    /// Porta chiusa o prova non conclusa (timeout, cancellazione).
    Closed,
    /// File descriptor esauriti anche dopo i retry: risultato non affidabile.
    FdExhausted,
}

/// Esito della scansione completa delle porte di un host.
enum ScanOutcome {
    /// Porte aperte rilevate (risultato affidabile).
    Open(Vec<u16>),
    /// File descriptor esauriti: il risultato non e affidabile.
    FdExhausted,
}

/// TCP connect sulle porte configurate. Con una cache condivisa registra in
/// coda l'esito della scansione, per essere consumato dal fetcher banner.
pub struct PortsFetcher {
    cache: Option<Arc<PortCache>>,
}

impl PortsFetcher {
    /// Crea un fetcher senza cache: comportamento identico a prima (nessun
    /// registro, nessuna condivisione con il banner).
    pub fn new() -> Self {
        Self { cache: None }
    }

    /// Crea un fetcher che registra l'esito della scansione in `cache`,
    /// condivisa via Arc con il fetcher banner.
    pub fn with_cache(cache: Arc<PortCache>) -> Self {
        Self { cache: Some(cache) }
    }

    /// Cache condivisa, solo per i test: consente di verificare con
    /// `Arc::ptr_eq` che ports e banner usano la stessa istanza.
    #[cfg(test)]
    pub(crate) fn cache_for_test(&self) -> Option<&Arc<PortCache>> {
        self.cache.as_ref()
    }
}

impl Default for PortsFetcher {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Fetcher for PortsFetcher {
    fn name(&self) -> &'static str {
        "ports"
    }

    /// Probe TCP connect sulle porte di `ctx.config.ports`, al massimo
    /// MAX_PARALLEL alla volta. Rispetta `timeout_ms` e il CancellationToken:
    /// alla cancellazione ritorna le porte aperte rilevate finora. Se i file
    /// descriptor si esauriscono ritorna FetchValue::Error invece di un
    /// elenco non affidabile.
    async fn fetch(&self, ip: IpAddr, ctx: &ScanContext) -> FetchValue {
        let timeout = Duration::from_millis(ctx.config.timeout_ms.max(1));
        let outcome = scan_ports(
            Arc::new(RealConnector),
            ip,
            &ctx.config.ports,
            timeout,
            &ctx.cancel,
        )
        .await;
        // Con cache condivisa: registra l'esito per il fetcher banner. Il
        // valore restituito da fetch non cambia.
        if let Some(cache) = &self.cache {
            match &outcome {
                ScanOutcome::Open(open) => cache.record(ip, PortScan::Open(open.clone())),
                ScanOutcome::FdExhausted => cache.record(ip, PortScan::Failed),
            }
        }
        match outcome {
            ScanOutcome::Open(open) => FetchValue::OpenPorts(open),
            ScanOutcome::FdExhausted => FetchValue::Error(ERROR_FD_EXHAUSTED.to_string()),
        }
    }
}

/// Internal abstraction for a single TCP connect attempt (T8.3). It lets
/// the tests inject a fake connector and verify that the port probes run
/// in parallel without touching the network. The production implementation
/// is `RealConnector`, which performs the same connect with timeout as
/// before; the cancellation select stays in `probe_once`, so the behaviour
/// is unchanged.
#[async_trait]
trait PortConnector: Send + Sync {
    /// One connect attempt with the given timeout window. Returns the
    /// classified outcome of the attempt.
    async fn connect(&self, ip: IpAddr, port: u16, timeout: Duration) -> ProbeResult;
}

/// Real connector used in production: TCP connect with timeout, classifying
/// the error (EMFILE/ENFILE vs closed).
struct RealConnector;

#[async_trait]
impl PortConnector for RealConnector {
    async fn connect(&self, ip: IpAddr, port: u16, timeout: Duration) -> ProbeResult {
        let result =
            tokio::time::timeout(timeout, tokio::net::TcpStream::connect((ip, port))).await;
        match result {
            Ok(Ok(_)) => ProbeResult::Open,
            Ok(Err(error)) => match classify_connect_error(&error) {
                ConnectOutcome::FdExhausted => ProbeResult::FdExhausted,
                ConnectOutcome::Closed => ProbeResult::Closed,
            },
            Err(_) => ProbeResult::Closed, // timeout: porta chiusa
        }
    }
}

/// Probe una TCP connect per ogni porta (uniche) con al massimo MAX_PARALLEL
/// connessioni in volo. Ritorna le porte aperte in ordine crescente, oppure
/// FdExhausted se almeno una prova e fallita per file descriptor esauriti.
async fn scan_ports<C: PortConnector + 'static>(
    connector: Arc<C>,
    ip: IpAddr,
    ports: &[u16],
    timeout: Duration,
    cancel: &CancellationToken,
) -> ScanOutcome {
    let mut unique = ports.to_vec();
    unique.sort_unstable();
    unique.dedup();
    let semaphore = Arc::new(Semaphore::new(MAX_PARALLEL));
    let mut tasks = Vec::with_capacity(unique.len());
    for port in unique {
        if cancel.is_cancelled() {
            break; // Cancellata: non lanciamo altre prove.
        }
        let semaphore = Arc::clone(&semaphore);
        let cancel = cancel.clone();
        let connector = Arc::clone(&connector);
        tasks.push(tokio::spawn(async move {
            (
                port,
                probe_once(&*connector, semaphore, ip, port, timeout, &cancel).await,
            )
        }));
    }
    let mut open_ports = Vec::new();
    let mut fd_exhausted = false;
    for task in tasks {
        if let Ok((port, result)) = task.await {
            match result {
                ProbeResult::Open => open_ports.push(port),
                ProbeResult::FdExhausted => fd_exhausted = true,
                ProbeResult::Closed => {}
            }
        }
    }
    if fd_exhausted {
        return ScanOutcome::FdExhausted;
    }
    open_ports.sort_unstable(); // gia ordinate: il contratto resta esplicito
    ScanOutcome::Open(open_ports)
}

/// Una singola prova: attende un permit dal semaphore (limite di
/// MAX_PARALLEL connect realmente in volo), poi connect con timeout e
/// rispetto della cancellazione. Se la connect fallisce per file descriptor
/// esauriti attende FD_RETRY_DELAY e ritenta fino a FD_RETRIES volte; se
/// fallisce di nuovo il risultato e non affidabile (FdExhausted).
/// Il semaphore arriva per valore (Arc): acquire_owned richiede Arc<Self>.
async fn probe_once<C: PortConnector>(
    connector: &C,
    semaphore: Arc<Semaphore>,
    ip: IpAddr,
    port: u16,
    timeout: Duration,
    cancel: &CancellationToken,
) -> ProbeResult {
    let Ok(permit) = semaphore.acquire_owned().await else {
        return ProbeResult::Closed; // semaphore chiuso: non accade in questo modulo
    };
    let _permit = permit;
    let mut retries = 0;
    loop {
        let result = tokio::select! {
            result = connector.connect(ip, port, timeout) => result,
            _ = cancel.cancelled() => return ProbeResult::Closed,
        };
        match result {
            ProbeResult::Open | ProbeResult::Closed => {
                debug!(%ip, port, open = result == ProbeResult::Open, "probe porta TCP");
                return result;
            }
            ProbeResult::FdExhausted if retries < FD_RETRIES => {
                retries += 1;
                debug!(%ip, port, retry = retries, "fd esauriti: ritento la connect");
                tokio::select! {
                    _ = tokio::time::sleep(FD_RETRY_DELAY) => {}
                    _ = cancel.cancelled() => return ProbeResult::Closed,
                }
            }
            ProbeResult::FdExhausted => {
                debug!(%ip, port, "fd esauriti: prova non affidabile");
                return ProbeResult::FdExhausted;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ScanConfig;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;
    use tokio::net::TcpListener;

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

    /// Listener su 127.0.0.1 con porta effimera: tiene la porta occupata.
    async fn open_listener() -> (TcpListener, u16) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind di test");
        let port = listener.local_addr().expect("local_addr").port();
        (listener, port)
    }

    #[tokio::test]
    async fn porta_aperta_rilevata_e_porta_chiusa_assente() {
        // Acceptance criterion: an ephemeral listener is detected as an
        // open port. Only the open port is in the request list: a released
        // port could be reused by a parallel test, so the "closed port
        // absent from the result" logic is verified deterministically by
        // closed_port_absent_from_result with the fake connector.
        let (listener, open) = open_listener().await;
        let ctx = context(1000, vec![open]);
        let value = PortsFetcher::new()
            .fetch(IpAddr::from([127, 0, 0, 1]), &ctx)
            .await;
        assert_eq!(value, FetchValue::OpenPorts(vec![open]));
        drop(listener);
    }

    #[tokio::test]
    async fn risultato_ordinate_e_senza_duplicati() {
        // Porte richieste volutamente disordinate e con un duplicato:
        // il risultato deve essere ordinato crescente e senza ripetizioni.
        let (l1, p1) = open_listener().await;
        let (l2, p2) = open_listener().await;
        let ctx = context(1000, vec![p2, p1, p2]);
        let value = PortsFetcher::new()
            .fetch(IpAddr::from([127, 0, 0, 1]), &ctx)
            .await;
        let mut expected = vec![p1, p2];
        expected.sort_unstable();
        assert_eq!(value, FetchValue::OpenPorts(expected));
        drop((l1, l2));
    }

    /// Fake connector for tests: records the maximum number of probes in
    /// flight at the same time and waits a short controlled moment before
    /// returning Closed. Used to verify that the port probes run in
    /// parallel without touching the network and without measuring real
    /// time (T8.3).
    struct FakeConnector {
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl PortConnector for FakeConnector {
        async fn connect(&self, _ip: IpAddr, _port: u16, _timeout: Duration) -> ProbeResult {
            let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(current, Ordering::SeqCst);
            // Short controlled wait so overlapping probes are observable.
            tokio::time::sleep(Duration::from_millis(20)).await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            ProbeResult::Closed
        }
    }

    #[tokio::test]
    async fn prove_in_parallelo_non_seriali_sul_timeout() {
        // The fake connector records the maximum number of probes in flight
        // at the same time: with 64 ports (> MAX_PARALLEL) the probes must
        // overlap (max > 1) and never exceed the concurrency limit. The
        // target IP is inert data (the connector is fake): 240.0.0.1 is a
        // reserved address that can never answer. No network and no real
        // time measurement (T8.3).
        let ports: Vec<u16> = (1024..1088).collect();
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let connector = Arc::new(FakeConnector {
            in_flight: Arc::clone(&in_flight),
            max_in_flight: Arc::clone(&max_in_flight),
        });
        let outcome = scan_ports(
            connector,
            IpAddr::from([240, 0, 0, 1]),
            &ports,
            Duration::from_millis(400),
            &CancellationToken::new(),
        )
        .await;
        match outcome {
            ScanOutcome::Open(open) => assert!(open.is_empty(), "no open ports expected"),
            ScanOutcome::FdExhausted => panic!("expected empty OpenPorts, got FdExhausted"),
        }
        let max = max_in_flight.load(Ordering::SeqCst);
        assert!(max > 1, "probes must run in parallel: max {max}");
        assert!(max <= MAX_PARALLEL, "concurrency limit exceeded: {max}");
    }

    /// Fake connector with a fixed per-port outcome: ports listed in
    /// `open_ports` answer Open, every other port answers Closed. Lets the
    /// tests verify the "closed port absent from the result" logic with
    /// arbitrary port numbers, without touching the network and without
    /// relying on a released ephemeral port staying free.
    struct FixedOutcomeConnector {
        open_ports: Vec<u16>,
    }

    #[async_trait]
    impl PortConnector for FixedOutcomeConnector {
        async fn connect(&self, _ip: IpAddr, port: u16, _timeout: Duration) -> ProbeResult {
            if self.open_ports.contains(&port) {
                ProbeResult::Open
            } else {
                ProbeResult::Closed
            }
        }
    }

    #[tokio::test]
    async fn closed_port_absent_from_result() {
        // Deterministic counterpart of the acceptance criterion: the fake
        // connector decides the outcome per port (arbitrary numbers, no
        // network). Port 80 is open, ports 81 and 82 are closed: only 80
        // must appear in the result. The target IP is inert data (the
        // connector is fake): 240.0.0.1 is a reserved address.
        let connector = Arc::new(FixedOutcomeConnector {
            open_ports: vec![80],
        });
        let outcome = scan_ports(
            connector,
            IpAddr::from([240, 0, 0, 1]),
            &[80, 81, 82],
            Duration::from_millis(400),
            &CancellationToken::new(),
        )
        .await;
        match outcome {
            ScanOutcome::Open(open) => assert_eq!(open, vec![80u16]),
            ScanOutcome::FdExhausted => panic!("expected OpenPorts, got FdExhausted"),
        }
    }

    #[tokio::test]
    async fn token_cancellato_termina_subito_senza_porte() {
        // Cancellazione prima dell'avvio: nessuna prova deve essere lanciata
        // e fetch deve terminare immediatamente con lista vuota.
        let (listener, open) = open_listener().await;
        let ctx = context(5000, vec![open]);
        ctx.cancel.cancel();
        let start = Instant::now();
        let value = PortsFetcher::new()
            .fetch(IpAddr::from([127, 0, 0, 1]), &ctx)
            .await;
        assert_eq!(value, FetchValue::OpenPorts(vec![]));
        assert!(start.elapsed() < Duration::from_secs(1));
        drop(listener);
    }

    #[tokio::test]
    async fn cache_registra_le_porte_aperte() {
        // Con cache condivisa: fetch registra le porte aperte (ordinate) e
        // il valore restituito non cambia.
        let (listener, open) = open_listener().await;
        let cache = Arc::new(PortCache::new());
        let fetcher = PortsFetcher::with_cache(Arc::clone(&cache));
        let ctx = context(1000, vec![open]);
        let value = fetcher.fetch(IpAddr::from([127, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::OpenPorts(vec![open]));
        assert_eq!(
            cache.take(IpAddr::from([127, 0, 0, 1])),
            Some(PortScan::Open(vec![open]))
        );
        drop(listener);
    }

    #[test]
    fn name_e_stabile() {
        assert_eq!(PortsFetcher::new().name(), "ports");
    }

    #[test]
    fn classify_connect_error_distingue_fd_esauriti_da_porta_chiusa() {
        use std::io::{Error, ErrorKind};
        // EMFILE/ENFILE: le risorse del nostro processo sono esaurite.
        assert_eq!(
            classify_connect_error(&Error::from_raw_os_error(24)),
            ConnectOutcome::FdExhausted
        );
        assert_eq!(
            classify_connect_error(&Error::from_raw_os_error(23)),
            ConnectOutcome::FdExhausted
        );
        // Ogni altro errore: la porta conta come chiusa.
        assert_eq!(
            classify_connect_error(&Error::new(ErrorKind::ConnectionRefused, "rifiuto")),
            ConnectOutcome::Closed
        );
        assert_eq!(
            classify_connect_error(&Error::new(ErrorKind::TimedOut, "timeout")),
            ConnectOutcome::Closed
        );
        assert_eq!(
            classify_connect_error(&Error::new(
                ErrorKind::NetworkUnreachable,
                "irraggiungibile"
            )),
            ConnectOutcome::Closed
        );
    }
}
