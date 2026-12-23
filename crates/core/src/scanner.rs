use crate::{
    config::ScanConfig,
    fetcher::{Fetcher, ScanContext},
    limits,
    result::{FetchValue, HostResult, ScanEvent},
};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};
use tokio::{
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

/// Capacita del canale degli eventi emessi dallo scanner.
const EVENT_CHANNEL_CAPACITY: usize = 256;

/// Handle di una scansione in corso.
pub struct ScanHandle {
    pub events: mpsc::Receiver<ScanEvent>,
    pub cancel: CancellationToken,
}

/// Avvia la scansione in background (richiede un runtime tokio attivo).
/// Il primo fetcher della lista deve essere "ping". Ritorna subito: gli
/// eventi arrivano su `events`, la cancellazione avviene tramite `cancel`.
/// Se `max_concurrency` e 0 viene usato 1. Se il receiver viene chiuso,
/// la scansione termina senza panic.
pub fn start_scan(
    targets: Vec<IpAddr>,
    config: ScanConfig,
    fetchers: Vec<Arc<dyn Fetcher>>,
) -> ScanHandle {
    let (tx, rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
    let cancel = CancellationToken::new();
    // La concorrenza e limitata anche dal numero di file descriptor
    // disponibili: sotto il limite richiesto si riduce per evitare errori
    // di sistema (file aperti) che darebbero risultati sbagliati. Il calcolo
    // copre anche le sonde di rilevamento TCP: per ogni host si contano
    // al massimo max(ports, probe_ports) connect simultanee.
    let limit = limits::current_fd_limit().unwrap_or(256);
    let probe_fds = if config.tcp_probe {
        config.probe_ports.len()
    } else {
        0
    };
    let effective = limits::safe_concurrency(
        config.max_concurrency,
        limit,
        config.ports.len().max(probe_fds),
    );
    if effective < config.max_concurrency {
        tracing::warn!(
            "concorrenza ridotta da {} a {} per il limite di file aperti ({})",
            config.max_concurrency,
            effective,
            limit
        );
    }
    let semaphore = Arc::new(Semaphore::new(effective));
    tokio::spawn(run_scan(
        targets,
        config,
        fetchers,
        tx,
        semaphore,
        cancel.clone(),
    ));
    ScanHandle { events: rx, cancel }
}

/// Task principale: lancia un task per host entro il limite di concorrenza,
/// attende il completamento di tutti e emette Finished una sola volta,
/// anche in caso di cancellazione o di receiver chiuso.
async fn run_scan(
    targets: Vec<IpAddr>,
    config: ScanConfig,
    fetchers: Vec<Arc<dyn Fetcher>>,
    tx: mpsc::Sender<ScanEvent>,
    semaphore: Arc<Semaphore>,
    cancel: CancellationToken,
) {
    let total = targets.len();
    let done = Arc::new(AtomicUsize::new(0));
    tracing::debug!("scansione avviata: {total} host");
    let mut set: JoinSet<()> = JoinSet::new();
    for ip in targets {
        // Receiver chiuso: interrompi e lascia che i task in corso finiscano.
        if tx.is_closed() {
            cancel.cancel();
            break;
        }
        let acquired = tokio::select! {
            res = semaphore.clone().acquire_owned() => res,
            _ = cancel.cancelled() => break,
        };
        let Ok(permit) = acquired else { break };
        set.spawn(scan_host(
            ip,
            permit,
            config.clone(),
            fetchers.clone(),
            tx.clone(),
            cancel.clone(),
            done.clone(),
            total,
        ));
    }
    // Svuota i task in corso (terminano subito alla cancellazione).
    while set.join_next().await.is_some() {}
    let _ = tx.send(ScanEvent::Finished).await;
    tracing::debug!("scansione terminata");
}

/// Elabora un singolo host: emette HostStarted, esegue i fetcher in ordine
/// e raccoglie i valori in HostResult (chiave = name()). Se il primo
/// fetcher (ping) riporta Dead o Error e skip_dead_hosts e true, i fetcher
/// successivi sono saltati (il valore del ping resta comunque nel risultato).
/// Emette HostDone e Progress; alla cancellazione esce senza emetterli.
#[allow(clippy::too_many_arguments)]
async fn scan_host(
    ip: IpAddr,
    _permit: OwnedSemaphorePermit,
    config: ScanConfig,
    fetchers: Vec<Arc<dyn Fetcher>>,
    tx: mpsc::Sender<ScanEvent>,
    cancel: CancellationToken,
    done: Arc<AtomicUsize>,
    total: usize,
) {
    let ctx = ScanContext { config, cancel };
    if tx.send(ScanEvent::HostStarted(ip)).await.is_err() {
        return;
    }
    let mut values = BTreeMap::new();
    if let Some((first, rest)) = fetchers.split_first() {
        let ping = run_fetcher(first.as_ref(), ip, &ctx).await;
        // Un ping Dead o in errore (es. risorse esaurite) non passa agli
        // altri fetcher: evita risultati sbagliati da errori di sistema.
        let skip_rest = matches!(ping, FetchValue::Dead | FetchValue::Error(_));
        values.insert(first.name().to_string(), ping);
        if !(skip_rest && ctx.config.skip_dead_hosts) {
            for fetcher in rest {
                let value = run_fetcher(fetcher.as_ref(), ip, &ctx).await;
                values.insert(fetcher.name().to_string(), value);
            }
        }
    }
    if ctx.cancel.is_cancelled() {
        return;
    }
    let result = HostResult { ip, values };
    if tx.send(ScanEvent::HostDone(result)).await.is_err() {
        return;
    }
    let count = done.fetch_add(1, Ordering::SeqCst) + 1;
    let _ = tx.send(ScanEvent::Progress { done: count, total }).await;
}

/// Esegue un fetcher rispettando la cancellazione: se il token viene
/// cancelato, restituisce subito un errore senza attendere il fetcher.
async fn run_fetcher(fetcher: &dyn Fetcher, ip: IpAddr, ctx: &ScanContext) -> FetchValue {
    tokio::select! {
        value = fetcher.fetch(ip, ctx) => value,
        _ = ctx.cancel.cancelled() => FetchValue::Error("scansione cancellata".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::time::Duration;

    /// Fetcher finto: dorme `delay_ms` e restituisce `value`, tracciando
    /// numero di chiamate e fetch in esecuzione contemporaneamente.
    struct FakeFetcher {
        name: &'static str,
        delay_ms: u64,
        value: FetchValue,
        active: Arc<AtomicUsize>,
        max_active: Arc<AtomicUsize>,
        calls: Arc<AtomicUsize>,
    }

    impl FakeFetcher {
        fn new(name: &'static str, delay_ms: u64, value: FetchValue) -> Arc<Self> {
            Arc::new(Self {
                name,
                delay_ms,
                value,
                active: Arc::new(AtomicUsize::new(0)),
                max_active: Arc::new(AtomicUsize::new(0)),
                calls: Arc::new(AtomicUsize::new(0)),
            })
        }
    }

    #[async_trait]
    impl Fetcher for FakeFetcher {
        fn name(&self) -> &'static str {
            self.name
        }

        async fn fetch(&self, _ip: IpAddr, ctx: &ScanContext) -> FetchValue {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let current = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active.fetch_max(current, Ordering::SeqCst);
            let value = tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(self.delay_ms)) => self.value.clone(),
                _ = ctx.cancel.cancelled() => FetchValue::Error("cancellato".to_string()),
            };
            self.active.fetch_sub(1, Ordering::SeqCst);
            value
        }
    }

    fn config(max_concurrency: usize, skip_dead_hosts: bool) -> ScanConfig {
        ScanConfig {
            max_concurrency,
            skip_dead_hosts,
            ..ScanConfig::default()
        }
    }

    fn ips(count: usize) -> Vec<IpAddr> {
        (1..=count)
            .map(|i| IpAddr::from([10, 0, 0, i as u8]))
            .collect()
    }

    /// Raccoglie eventi fino a Finished (incluso).
    async fn collect(mut rx: mpsc::Receiver<ScanEvent>) -> Vec<ScanEvent> {
        let mut events = Vec::new();
        while let Some(event) = rx.recv().await {
            let finished = matches!(event, ScanEvent::Finished);
            events.push(event);
            if finished {
                break;
            }
        }
        events
    }

    fn count(events: &[ScanEvent], predicate: fn(&ScanEvent) -> bool) -> usize {
        events.iter().filter(|event| predicate(event)).count()
    }

    #[tokio::test]
    async fn tutti_gl_host_producono_host_done() {
        let ping = FakeFetcher::new("ping", 5, FetchValue::Alive { rtt_ms: 1 });
        let handle = start_scan(ips(5), config(4, true), vec![ping.clone()]);
        let events = collect(handle.events).await;
        assert_eq!(
            count(&events, |e| matches!(e, ScanEvent::HostStarted(_))),
            5
        );
        assert_eq!(count(&events, |e| matches!(e, ScanEvent::HostDone(_))), 5);
        assert_eq!(count(&events, |e| matches!(e, ScanEvent::Finished)), 1);
        assert!(events
            .last()
            .is_some_and(|e| matches!(e, ScanEvent::Finished)));
        assert!(events
            .iter()
            .any(|e| matches!(e, ScanEvent::Progress { done: 5, total: 5 })));
        assert_eq!(ping.calls.load(Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn target_vuoti_emettono_finished() {
        let ping = FakeFetcher::new("ping", 1, FetchValue::Alive { rtt_ms: 1 });
        let handle = start_scan(vec![], config(4, true), vec![ping]);
        let events = collect(handle.events).await;
        assert_eq!(events.len(), 1);
        assert!(matches!(events[0], ScanEvent::Finished));
    }

    #[tokio::test]
    async fn concorrenza_non_supera_il_limite() {
        let ping = FakeFetcher::new("ping", 20, FetchValue::Alive { rtt_ms: 1 });
        let max_seen = ping.max_active.clone();
        let handle = start_scan(ips(10), config(2, true), vec![ping]);
        collect(handle.events).await;
        let max_seen = max_seen.load(Ordering::SeqCst);
        assert!(max_seen >= 1, "almeno un fetch deve essere partito");
        assert!(max_seen <= 2, "concorrenza massima superata: {max_seen}");
    }

    #[tokio::test]
    async fn concorrenza_osservata_non_supera_safe_concurrency() {
        // Stesso limite usato da start_scan: la concorrenza massima osservata
        // non deve superare safe_concurrency calcolato con quel limite.
        let limit = limits::current_fd_limit().unwrap_or(256);
        let cfg = config(200, true);
        let expected = limits::safe_concurrency(cfg.max_concurrency, limit, cfg.ports.len());
        let ping = FakeFetcher::new("ping", 20, FetchValue::Alive { rtt_ms: 1 });
        let max_seen = ping.max_active.clone();
        let handle = start_scan(ips(50), cfg, vec![ping]);
        collect(handle.events).await;
        let max_seen = max_seen.load(Ordering::SeqCst);
        assert!(max_seen >= 1, "almeno un fetch deve essere partito");
        assert!(
            max_seen <= expected,
            "concorrenza massima {max_seen} supera il limite atteso {expected}"
        );
    }

    #[tokio::test]
    async fn cancellazione_termina_entro_un_secondo() {
        let ping = FakeFetcher::new("ping", 5_000, FetchValue::Alive { rtt_ms: 1 });
        let handle = start_scan(ips(20), config(4, true), vec![ping]);
        let cancel = handle.cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancel.cancel();
        });
        let events = tokio::time::timeout(Duration::from_secs(1), collect(handle.events))
            .await
            .expect("la scansione deve terminare entro 1 secondo");
        assert_eq!(count(&events, |e| matches!(e, ScanEvent::Finished)), 1);
        // Gli host in corso non devono essere stati completati.
        assert!(count(&events, |e| matches!(e, ScanEvent::HostDone(_))) < 20);
    }

    #[tokio::test]
    async fn host_morti_non_invocano_fetcher_successivi() {
        let ping = FakeFetcher::new("ping", 1, FetchValue::Dead);
        let ports = FakeFetcher::new("ports", 1, FetchValue::OpenPorts(vec![22]));
        let ports_calls = ports.calls.clone();
        let handle = start_scan(ips(3), config(4, true), vec![ping.clone(), ports.clone()]);
        let events = collect(handle.events).await;
        assert_eq!(ports_calls.load(Ordering::SeqCst), 0);
        let results: Vec<&HostResult> = events
            .iter()
            .filter_map(|e| match e {
                ScanEvent::HostDone(result) => Some(result),
                _ => None,
            })
            .collect();
        assert_eq!(results.len(), 3);
        for result in results {
            assert_eq!(result.values.get("ping"), Some(&FetchValue::Dead));
            assert!(!result.values.contains_key("ports"));
        }
    }

    #[tokio::test]
    async fn ping_in_errore_non_invoca_fetcher_successivi() {
        let ping = FakeFetcher::new(
            "ping",
            1,
            FetchValue::Error("troppi file aperti".to_string()),
        );
        let ports = FakeFetcher::new("ports", 1, FetchValue::OpenPorts(vec![22]));
        let ports_calls = ports.calls.clone();
        let handle = start_scan(ips(3), config(4, true), vec![ping.clone(), ports.clone()]);
        let events = collect(handle.events).await;
        assert_eq!(ports_calls.load(Ordering::SeqCst), 0);
        let results: Vec<&HostResult> = events
            .iter()
            .filter_map(|e| match e {
                ScanEvent::HostDone(result) => Some(result),
                _ => None,
            })
            .collect();
        assert_eq!(results.len(), 3);
        for result in results {
            // Il valore Error del ping resta nel risultato dell'host.
            assert!(matches!(
                result.values.get("ping"),
                Some(FetchValue::Error(_))
            ));
            assert!(!result.values.contains_key("ports"));
        }
    }

    #[tokio::test]
    async fn ping_vivo_invoca_tutti_i_fetcher() {
        let ping = FakeFetcher::new("ping", 1, FetchValue::Alive { rtt_ms: 1 });
        let ports = FakeFetcher::new("ports", 1, FetchValue::OpenPorts(vec![22]));
        let ports_calls = ports.calls.clone();
        let handle = start_scan(ips(2), config(4, true), vec![ping, ports.clone()]);
        let events = collect(handle.events).await;
        assert_eq!(ports_calls.load(Ordering::SeqCst), 2);
        let results: Vec<&HostResult> = events
            .iter()
            .filter_map(|e| match e {
                ScanEvent::HostDone(result) => Some(result),
                _ => None,
            })
            .collect();
        for result in results {
            assert!(matches!(
                result.values.get("ping"),
                Some(FetchValue::Alive { .. })
            ));
            assert_eq!(
                result.values.get("ports"),
                Some(&FetchValue::OpenPorts(vec![22]))
            );
        }
    }

    #[tokio::test]
    async fn con_skip_dead_hosts_false_i_fetcher_vengono_eseguiti() {
        let ping = FakeFetcher::new("ping", 1, FetchValue::Dead);
        let ports = FakeFetcher::new("ports", 1, FetchValue::OpenPorts(vec![]));
        let ports_calls = ports.calls.clone();
        let handle = start_scan(ips(2), config(4, false), vec![ping, ports.clone()]);
        collect(handle.events).await;
        assert_eq!(ports_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn con_skip_dead_hosts_false_anche_ping_in_errore_esegue_i_fetcher() {
        let ping = FakeFetcher::new("ping", 1, FetchValue::Error("errore".to_string()));
        let ports = FakeFetcher::new("ports", 1, FetchValue::OpenPorts(vec![]));
        let ports_calls = ports.calls.clone();
        let handle = start_scan(ips(2), config(4, false), vec![ping, ports.clone()]);
        collect(handle.events).await;
        assert_eq!(ports_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn receiver_chiuso_termina_senza_panic() {
        let ping = FakeFetcher::new("ping", 5, FetchValue::Alive { rtt_ms: 1 });
        let (tx, rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let semaphore = Arc::new(Semaphore::new(4));
        let task = tokio::spawn(run_scan(
            ips(10),
            config(4, true),
            vec![ping],
            tx,
            semaphore,
            CancellationToken::new(),
        ));
        drop(rx);
        // Il task deve completarsi senza panic anche col receiver chiuso.
        task.await.expect("run_scan non deve andare in panic");
    }
}
