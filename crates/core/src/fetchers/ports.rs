//! Scansione porte TCP con parallelo limitato.
//!
//! Le connect sono lanciate come task tokio e limitate a MAX_PARALLEL
//! connessioni simultanee per host tramite `tokio::sync::Semaphore`.

use crate::{
    fetcher::{Fetcher, ScanContext},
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

/// TCP connect sulle porte configurate.
pub struct PortsFetcher;

#[async_trait]
impl Fetcher for PortsFetcher {
    fn name(&self) -> &'static str {
        "ports"
    }

    /// Probe TCP connect sulle porte di `ctx.config.ports`, al massimo
    /// MAX_PARALLEL alla volta. Rispetta `timeout_ms` e il CancellationToken:
    /// alla cancellazione ritorna le porte aperte rilevate finora.
    async fn fetch(&self, ip: IpAddr, ctx: &ScanContext) -> FetchValue {
        let timeout = Duration::from_millis(ctx.config.timeout_ms.max(1));
        let open = scan_ports(ip, &ctx.config.ports, timeout, &ctx.cancel).await;
        FetchValue::OpenPorts(open)
    }
}

/// Probe una TCP connect per ogni porta (uniche) con al massimo MAX_PARALLEL
/// connessioni in volo. Ritorna le porte aperte in ordine crescente.
async fn scan_ports(
    ip: IpAddr,
    ports: &[u16],
    timeout: Duration,
    cancel: &CancellationToken,
) -> Vec<u16> {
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
        tasks.push(tokio::spawn(async move {
            (
                port,
                probe_once(semaphore, ip, port, timeout, &cancel).await,
            )
        }));
    }
    let mut open_ports = Vec::new();
    for task in tasks {
        if let Ok((port, true)) = task.await {
            open_ports.push(port);
        }
    }
    open_ports.sort_unstable(); // gia ordinate: il contratto resta esplicito
    open_ports
}

/// Una singola prova: attende un permit dal semaphore (limite di
/// MAX_PARALLEL connect realmente in volo), poi connect con timeout e
/// rispetto della cancellazione. True se la porta accetta la connessione.
/// Il semaphore arriva per valore (Arc): acquire_owned richiede Arc<Self>.
async fn probe_once(
    semaphore: Arc<Semaphore>,
    ip: IpAddr,
    port: u16,
    timeout: Duration,
    cancel: &CancellationToken,
) -> bool {
    let Ok(permit) = semaphore.acquire_owned().await else {
        return false; // semaphore chiuso: non accade in questo modulo
    };
    let _permit = permit;
    let open = tokio::select! {
        result = tokio::time::timeout(timeout, tokio::net::TcpStream::connect((ip, port))) => {
            matches!(result, Ok(Ok(_)))
        }
        _ = cancel.cancelled() => false,
    };
    debug!(%ip, port, open, "probe porta TCP");
    open
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ScanConfig;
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

    /// Porta effimera subito liberata: sulla loopback la connect viene
    /// rifiutata all'istante (porta chiusa).
    async fn closed_port() -> u16 {
        let (_, port) = open_listener().await;
        port
    }

    #[tokio::test]
    async fn porta_aperta_rilevata_e_porta_chiusa_assente() {
        // Criterio di accettazione: listener effimero rilevato, porta
        // chiusa assente dal risultato.
        let (listener, open) = open_listener().await;
        let closed = closed_port().await;
        let ctx = context(1000, vec![open, closed]);
        let value = PortsFetcher.fetch(IpAddr::from([127, 0, 0, 1]), &ctx).await;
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
        let value = PortsFetcher.fetch(IpAddr::from([127, 0, 0, 1]), &ctx).await;
        let mut expected = vec![p1, p2];
        expected.sort_unstable();
        assert_eq!(value, FetchValue::OpenPorts(expected));
        drop((l1, l2));
    }

    #[tokio::test]
    async fn prove_in_parallelo_non_seriali_sul_timeout() {
        // 192.0.2.1 (RFC 5737, non instradabile): ogni connect impiega il
        // timeout pieno. Con 64 porte (> MAX_PARALLEL) il bound e di ~2 round
        // di timeout; in seriale servirebbero 64 x 400ms >= 25s.
        let ports: Vec<u16> = (1024..1088).collect();
        let ctx = context(400, ports);
        let start = Instant::now();
        let value = PortsFetcher.fetch(IpAddr::from([192, 0, 2, 1]), &ctx).await;
        assert_eq!(value, FetchValue::OpenPorts(vec![]));
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "prove non parallele: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn token_cancellato_termina_subito_senza_porte() {
        // Cancellazione prima dell'avvio: nessuna prova deve essere lanciata
        // e fetch deve terminare immediatamente con lista vuota.
        let (listener, open) = open_listener().await;
        let ctx = context(5000, vec![open]);
        ctx.cancel.cancel();
        let start = Instant::now();
        let value = PortsFetcher.fetch(IpAddr::from([127, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::OpenPorts(vec![]));
        assert!(start.elapsed() < Duration::from_secs(1));
        drop(listener);
    }

    #[test]
    fn name_e_stabile() {
        assert_eq!(PortsFetcher.name(), "ports");
    }
}
