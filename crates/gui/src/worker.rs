//! Ponte tra il runtime tokio e la UI egui.
//!
//! `Worker` possiede il runtime multi-thread, avvia le scansioni tramite
//! `start_scan`, inoltra gli eventi su un canale `std::sync::mpsc` (leggibile
//! senza blocchi dal thread della UI) e richiede un repaint dopo ogni evento.

use eframe::egui;
use rustscan_core::{
    config::ScanConfig, fetcher::Fetcher, fetchers::default_fetchers, result::ScanEvent,
    scanner::start_scan,
};
use std::{
    net::IpAddr,
    sync::{
        mpsc::{self, Receiver, Sender},
        Arc,
    },
};

/// Closure che interrompe la scansione in corso. E' salvata come closure perche
/// il crate gui non dipende da tokio-util e non puo nominare direttamente
/// `CancellationToken` (vedi regola 4 di AGENTS.md).
type CancelScan = Box<dyn Fn() + Send + Sync>;

/// Ponte tra il runtime tokio e la UI: possiede il runtime, il receiver degli
/// eventi e il mezzo per cancellare la scansione in corso.
pub struct Worker {
    rt: tokio::runtime::Runtime,
    rx: Option<Receiver<ScanEvent>>,
    cancel_scan: Option<CancelScan>,
}

impl Worker {
    /// Crea il runtime tokio multi-thread.
    pub fn new() -> Result<Self, std::io::Error> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        Ok(Self {
            rt,
            rx: None,
            cancel_scan: None,
        })
    }

    /// Avvia una scansione (cancella quella precedente, se attiva).
    ///
    /// Entra nel runtime, chiama `start_scan` con i fetcher predefiniti
    /// (`default_fetchers()`) e spawna un task che inoltra ogni evento sul
    /// canale `std` interno, richiedendo un repaint della UI dopo ciascuno.
    /// Ogni scansione riceve un canale nuovo: gli eventi residui della
    /// precedente vengono scartati quando il vecchio receiver cade.
    ///
    /// La logica effettiva vive in [`Self::start_with_fetchers`], che accetta
    /// una lista di fetcher esplicita: cosi i test possono usare fetcher
    /// finti senza dipendere dalla rete, senza cambiare la firma di `start`.
    pub fn start(&mut self, targets: Vec<IpAddr>, config: ScanConfig, ctx: egui::Context) {
        self.start_with_fetchers(targets, config, ctx, default_fetchers());
    }

    /// Avvia una scansione con una lista di fetcher fornita dal chiamante.
    ///
    /// Come [`Self::start`], ma i fetcher sono passate esplicitamente invece
    /// di essere presi da `default_fetchers()`. La logica e identica:
    /// cancella la scansione precedente, crea un canale nuovo, entra nel
    /// runtime, chiama `start_scan` e inoltra gli eventi richiedendo un
    /// repaint della UI dopo ciascuno.
    pub fn start_with_fetchers(
        &mut self,
        targets: Vec<IpAddr>,
        config: ScanConfig,
        ctx: egui::Context,
        fetchers: Vec<Arc<dyn Fetcher>>,
    ) {
        // Cancella la scansione precedente: i suoi eventi non arrivano piu.
        if let Some(cancel) = self.cancel_scan.as_ref() {
            cancel();
        }
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        let _guard = self.rt.enter();
        let handle = start_scan(targets, config, fetchers);
        let cancel = handle.cancel.clone();
        self.cancel_scan = Some(Box::new(move || cancel.cancel()));
        tokio::spawn(forward_events(handle.events, tx, ctx));
    }

    /// Richiede l'interruzione della scansione in corso.
    pub fn stop(&self) {
        if let Some(cancel) = self.cancel_scan.as_ref() {
            cancel();
        }
    }

    /// Restituisce al massimo `max` eventi, senza bloccare.
    pub fn poll(&mut self, max: usize) -> Vec<ScanEvent> {
        let mut events = Vec::new();
        let Some(rx) = self.rx.as_mut() else {
            return events;
        };
        while events.len() < max {
            match rx.try_recv() {
                Ok(event) => events.push(event),
                Err(_) => break,
            }
        }
        events
    }
}

/// Inoltra ogni evento dal canale tokio al canale `std`, richiedendo un
/// repaint della UI dopo ogni evento. Si ferma quando il receiver viene
/// chiuso (errore di invio).
async fn forward_events(
    mut events: tokio::sync::mpsc::Receiver<ScanEvent>,
    tx: Sender<ScanEvent>,
    ctx: egui::Context,
) {
    while let Some(event) = events.recv().await {
        if tx.send(event).is_err() {
            break;
        }
        ctx.request_repaint();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustscan_core::{fetcher::ScanContext, result::FetchValue, target::parse_targets};
    use std::time::{Duration, Instant};

    /// Cicla `poll` fino a quando il predicato e soddisfatto o scade la
    /// scadenza; restituisce tutti gli eventi raccolti.
    fn poll_until(
        worker: &mut Worker,
        deadline: Duration,
        predicate: impl Fn(&ScanEvent) -> bool,
    ) -> Vec<ScanEvent> {
        let start = Instant::now();
        let mut events = Vec::new();
        while start.elapsed() < deadline {
            events.extend(worker.poll(64));
            if events.iter().any(&predicate) {
                return events;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        events
    }

    /// Fetcher finto per i test: risponde subito "vivo" con rtt di 1 ms.
    ///
    /// Il crate gui non dipende da `async-trait`, quindi il trait `Fetcher`
    /// viene implementato a mano usando la firma desugata dal macro: `fetch`
    /// restituisce un future boxed (`Pin<Box<dyn Future + Send>>`).
    struct FakePing;

    impl Fetcher for FakePing {
        fn name(&self) -> &'static str {
            "ping"
        }

        fn fetch<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _ip: IpAddr,
            _ctx: &'life1 ScanContext,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = FetchValue> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { FetchValue::Alive { rtt_ms: 1 } })
        }
    }

    /// Fetcher finto per i test: dorme 50 ms e rispetta `ctx.cancel`
    /// (si ferma subito alla cancellazione). Serve a tenere la scansione in
    /// vita abbastanza da testarne lo stop in modo deterministico.
    struct FakeSlow;

    impl Fetcher for FakeSlow {
        fn name(&self) -> &'static str {
            "slow"
        }

        fn fetch<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _ip: IpAddr,
            ctx: &'life1 ScanContext,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = FetchValue> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {
                        FetchValue::Text("slow".to_string())
                    }
                    _ = ctx.cancel.cancelled() => FetchValue::NotAvailable,
                }
            })
        }
    }

    #[test]
    fn new_crea_il_runtime() {
        assert!(Worker::new().is_ok());
    }

    #[test]
    fn start_e_poll_riceve_host_done_e_finished_su_loopback() {
        let mut worker = Worker::new().expect("il runtime deve crearsi");
        let ctx = egui::Context::default();
        worker.start(
            vec![IpAddr::from([127, 0, 0, 1])],
            ScanConfig::default(),
            ctx,
        );
        let events = poll_until(&mut worker, Duration::from_secs(5), |event| {
            matches!(event, ScanEvent::Finished)
        });
        assert!(
            events
                .iter()
                .any(|event| matches!(event, ScanEvent::Finished)),
            "Finished deve arrivare entro 5 secondi"
        );
        assert!(
            events
                .iter()
                .any(|event| matches!(event, ScanEvent::HostDone(_))),
            "deve arrivare almeno un HostDone"
        );
    }

    #[test]
    fn stop_termina_la_scansione_entro_due_secondi() {
        let mut worker = Worker::new().expect("il runtime deve crearsi");
        // 5000 target distinti generati programmaticamente: nessun accesso
        // alla rete, cosi il test non e influenzato dall'esecuzione parallela.
        let targets: Vec<IpAddr> = (0..5000u32)
            .map(|i| {
                IpAddr::from(std::net::Ipv4Addr::new(
                    10,
                    (i >> 8) as u8,
                    (i & 0xff) as u8,
                    1,
                ))
            })
            .collect();
        assert_eq!(targets.len(), 5000, "devono esserci 5000 target distinti");
        let config = ScanConfig {
            max_concurrency: 20,
            ..ScanConfig::default()
        };
        let ctx = egui::Context::default();
        worker.start_with_fetchers(
            targets,
            config,
            ctx,
            vec![Arc::new(FakePing), Arc::new(FakeSlow)],
        );
        // La scansione deve essere davvero in corso: attendi un HostStarted.
        let events = poll_until(&mut worker, Duration::from_secs(5), |event| {
            matches!(event, ScanEvent::HostStarted(_))
        });
        assert!(
            events
                .iter()
                .any(|event| matches!(event, ScanEvent::HostStarted(_))),
            "deve arrivare almeno un HostStarted prima dello stop"
        );
        // Misura con Instant il tempo dallo stop a Finished: deve essere < 2 s.
        let start = Instant::now();
        worker.stop();
        let events = poll_until(&mut worker, Duration::from_secs(2), |event| {
            matches!(event, ScanEvent::Finished)
        });
        let elapsed = start.elapsed();
        assert!(
            events
                .iter()
                .any(|event| matches!(event, ScanEvent::Finished)),
            "Finished deve arrivare entro 2 secondi dopo lo stop"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "lo stop deve terminare la scansione in meno di 2 secondi ({} ms)",
            elapsed.as_millis()
        );
    }

    #[test]
    fn poll_non_supera_il_limite_max() {
        let mut worker = Worker::new().expect("il runtime deve crearsi");
        assert!(worker.poll(0).is_empty(), "max=0 non deve produrre eventi");
        let ctx = egui::Context::default();
        worker.start(
            vec![IpAddr::from([127, 0, 0, 1])],
            ScanConfig::default(),
            ctx,
        );
        let start = Instant::now();
        let mut finished = false;
        while start.elapsed() < Duration::from_secs(5) && !finished {
            let batch = worker.poll(1);
            assert!(
                batch.len() <= 1,
                "poll(1) ha restituito {} eventi",
                batch.len()
            );
            finished = batch
                .iter()
                .any(|event| matches!(event, ScanEvent::Finished));
            if batch.is_empty() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert!(finished, "Finished deve arrivare entro 5 secondi");
    }

    #[test]
    fn nuova_start_cancella_la_scansione_precedente() {
        let mut worker = Worker::new().expect("il runtime deve crearsi");
        let ctx = egui::Context::default();
        // Prima scansione: 4 target con fetcher finti lenti, cosi resta in
        // corso quando parte la seconda (niente rete, timing deterministico).
        let targets = parse_targets("127.0.0.1-127.0.0.4").expect("target validi");
        let config = ScanConfig {
            max_concurrency: 20,
            ..ScanConfig::default()
        };
        worker.start_with_fetchers(
            targets,
            config,
            ctx.clone(),
            vec![Arc::new(FakePing), Arc::new(FakeSlow)],
        );
        std::thread::sleep(Duration::from_millis(20));
        // Seconda scansione: sostituisce la prima, che viene cancellata.
        worker.start(
            vec![IpAddr::from([127, 0, 0, 1])],
            ScanConfig::default(),
            ctx,
        );
        let events = poll_until(&mut worker, Duration::from_secs(5), |event| {
            matches!(event, ScanEvent::Finished)
        });
        assert!(
            events
                .iter()
                .any(|event| matches!(event, ScanEvent::Finished)),
            "la seconda scansione deve completare entro 5 secondi"
        );
        assert!(
            events
                .iter()
                .any(|event| matches!(event, ScanEvent::HostDone(_))),
            "deve arrivare almeno un HostDone"
        );
    }
}
