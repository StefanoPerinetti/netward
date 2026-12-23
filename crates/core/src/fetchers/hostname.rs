//! Reverse DNS (record PTR) tramite hickory-resolver.
//!
//! Usa il resolver di sistema (`/etc/resolv.conf` su Unix, registro su
//! Windows). Gli errori di risoluzione non sono fatali: restituiscono
//! sempre `Hostname(None)`, mai `Error` ne un panic.

use crate::{
    fetcher::{Fetcher, ScanContext},
    result::FetchValue,
};
use async_trait::async_trait;
use hickory_resolver::lookup::Lookup;
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use hickory_resolver::TokioResolver;
use std::net::IpAddr;
use std::time::Duration;
use tracing::debug;

/// Reverse DNS con timeout.
pub struct HostnameFetcher;

#[async_trait]
impl Fetcher for HostnameFetcher {
    fn name(&self) -> &'static str {
        "hostname"
    }

    /// Lookup PTR con timeout `ctx.config.timeout_ms` (via `tokio::time::timeout`).
    /// Ogni errore (configurazione di sistema mancante, NXDOMAIN, timeout)
    /// produce `Hostname(None)`: il fetcher non fallisce mai in modo fatale.
    async fn fetch(&self, ip: IpAddr, ctx: &ScanContext) -> FetchValue {
        let timeout = Duration::from_millis(ctx.config.timeout_ms);
        let resolver = match TokioResolver::builder_tokio().and_then(|builder| builder.build()) {
            Ok(resolver) => resolver,
            Err(err) => {
                debug!(%ip, "resolver di sistema non disponibile: {err}");
                return FetchValue::Hostname(None);
            }
        };
        // Nome di reverse DNS (FQDN: `Name::from(IpAddr)` produce un nome
        // fully qualified, quindi nessun dominio di ricerca viene aggiunto).
        let name = Name::from(ip);
        match tokio::time::timeout(timeout, resolver.lookup(name, RecordType::PTR)).await {
            Ok(Ok(lookup)) => FetchValue::Hostname(first_hostname(&lookup)),
            Ok(Err(err)) => {
                debug!(%ip, "risoluzione PTR fallita: {err}");
                FetchValue::Hostname(None)
            }
            Err(_) => {
                debug!(%ip, "timeout di {timeout:?} scaduto durante la lookup PTR");
                FetchValue::Hostname(None)
            }
        }
    }
}

/// Prende il primo record PTR non vuoto e rimuove il punto finale eventuale.
/// I nomi FQDN formattati da hickory terminano con '.', es. "localhost.".
fn first_hostname(lookup: &Lookup) -> Option<String> {
    lookup
        .answers()
        .iter()
        .filter_map(|record| match &record.data {
            RData::PTR(ptr) => Some(ptr.0.to_string()),
            _ => None,
        })
        .find(|name| !name.is_empty())
        .map(|name| strip_trailing_dot(&name).to_string())
}

/// Rimuove un singolo punto finale (`strip_suffix`, non trim generalizzato).
fn strip_trailing_dot(name: &str) -> &str {
    name.strip_suffix('.').unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ScanConfig;
    use std::net::Ipv6Addr;
    use tokio_util::sync::CancellationToken;

    fn context(timeout_ms: u64) -> ScanContext {
        ScanContext {
            config: ScanConfig {
                timeout_ms,
                ..ScanConfig::default()
            },
            cancel: CancellationToken::new(),
        }
    }

    #[tokio::test]
    async fn fetch_loopback_nessun_panic_e_dentro_il_timeout() {
        // Criterio di accettazione: 127.0.0.1 non va in panic e non blocca
        // oltre il timeout; il bound esterno intercetta eventuali deadlock.
        let ctx = context(300);
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            HostnameFetcher.fetch(IpAddr::from([127, 0, 0, 1]), &ctx),
        )
        .await;
        let value = result.expect("fetch non deve bloccare oltre il timeout");
        assert!(matches!(value, FetchValue::Hostname(_)));
    }

    #[tokio::test]
    async fn fetch_ipv6_loopback_nessun_panic() {
        // pure64/ipv6 reverse: stessa garanzia, nessun panic su Any error.
        let ctx = context(300);
        let value = HostnameFetcher
            .fetch(IpAddr::from(Ipv6Addr::LOCALHOST), &ctx)
            .await;
        assert!(matches!(value, FetchValue::Hostname(_)));
    }

    #[test]
    fn strip_punto_finale_rimuove_un_singolo_punto() {
        assert_eq!(strip_trailing_dot("localhost."), "localhost");
        assert_eq!(strip_trailing_dot("example.com"), "example.com");
        assert_eq!(strip_trailing_dot("."), "");
        assert_eq!(strip_trailing_dot(""), "");
        // Rimuove un solo punto, non tutti i punti finali consecutivi.
        assert_eq!(strip_trailing_dot("a.."), "a.");
    }

    #[test]
    fn name_e_stabile() {
        assert_eq!(HostnameFetcher.name(), "hostname");
    }
}
