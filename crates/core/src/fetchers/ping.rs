use crate::{
    fetcher::{Fetcher, ScanContext},
    limits,
    result::FetchValue,
};
use async_trait::async_trait;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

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

    /// Ping ICMP non privilegiato; se il socket ICMP non e disponibile
    /// ripiega su TCP connect sulle porte configurate. Restituisce Alive o
    /// Dead, oppure Error se le risorse di sistema sono esaurite (risultato
    /// non affidabile); mai panic. Gli indirizzi non IPv4 sono Considerati
    /// morti perche l'MVP supporta solo IPv4 (vedi SPEC).
    async fn fetch(&self, ip: IpAddr, ctx: &ScanContext) -> FetchValue {
        let IpAddr::V4(ipv4) = ip else {
            return FetchValue::Dead;
        };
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
}
