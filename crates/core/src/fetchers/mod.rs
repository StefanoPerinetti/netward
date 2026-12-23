pub mod arp_table;
pub mod banner;
pub mod hostname;
pub mod mac;
pub mod ping;
pub mod port_cache;
pub mod ports;
pub mod vendor;

use crate::fetcher::Fetcher;
use banner::BannerFetcher;
use hostname::HostnameFetcher;
use mac::MacFetcher;
use ping::PingFetcher;
use port_cache::PortCache;
use ports::PortsFetcher;
use std::sync::Arc;
use vendor::VendorFetcher;

/// Restituisce la lista predefinita di fetcher nell'ordine di esecuzione:
/// ping, hostname, ports, mac, vendor, banner. Il ping deve essere sempre il
/// primo (vedi SPEC). Ports e banner condividono la stessa `PortCache`.
pub fn default_fetchers() -> Vec<Arc<dyn Fetcher>> {
    let (ports, banner) = shared_cache_fetchers();
    vec![
        Arc::new(PingFetcher),
        Arc::new(HostnameFetcher),
        ports,
        Arc::new(MacFetcher),
        Arc::new(VendorFetcher),
        banner,
    ]
}

/// Costruisce PortsFetcher e BannerFetcher con la stessa `PortCache`
/// condivisa: il fetcher ports registra l'esito della scansione, il banner
/// la consuma per sondata solo le porte gia note.
fn shared_cache_fetchers() -> (Arc<PortsFetcher>, Arc<BannerFetcher>) {
    let cache = Arc::new(PortCache::new());
    (
        Arc::new(PortsFetcher::with_cache(Arc::clone(&cache))),
        Arc::new(BannerFetcher::with_cache(cache)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn il_primo_fetcher_si_chiama_ping() {
        let fetchers = default_fetchers();
        let first = fetchers.first().expect("deve esserci almeno un fetcher");
        assert_eq!(first.name(), "ping");
    }

    #[test]
    fn i_nomi_dei_fetcher_sono_tutti_distinti() {
        let fetchers = default_fetchers();
        let mut names: Vec<&str> = fetchers.iter().map(|f| f.name()).collect();
        let unique = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(
            names.len(),
            unique,
            "nomi duplicati tra i fetcher: {:?}",
            fetchers.iter().map(|f| f.name()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn ports_e_banner_condividono_la_stessa_cache() {
        // default_fetchers usa shared_cache_fetchers: ports e banner devono
        // puntare alla stessa istanza di PortCache (Arc::ptr_eq).
        let (ports, banner) = shared_cache_fetchers();
        let p = ports.cache_for_test().expect("ports ha la cache");
        let b = banner.cache_for_test().expect("banner ha la cache");
        assert!(
            Arc::ptr_eq(p, b),
            "ports e banner devono condividere la cache"
        );
    }
}
