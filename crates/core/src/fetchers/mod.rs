pub mod banner;
pub mod hostname;
pub mod mac;
pub mod ping;
pub mod ports;
pub mod vendor;

use crate::fetcher::Fetcher;
use banner::BannerFetcher;
use hostname::HostnameFetcher;
use mac::MacFetcher;
use ping::PingFetcher;
use ports::PortsFetcher;
use std::sync::Arc;
use vendor::VendorFetcher;

/// Restituisce la lista predefinita di fetcher nell'ordine di esecuzione:
/// ping, hostname, ports, mac, vendor, banner. Il ping deve essere sempre il
/// primo (vedi SPEC).
pub fn default_fetchers() -> Vec<Arc<dyn Fetcher>> {
    vec![
        Arc::new(PingFetcher),
        Arc::new(HostnameFetcher),
        Arc::new(PortsFetcher),
        Arc::new(MacFetcher),
        Arc::new(VendorFetcher),
        Arc::new(BannerFetcher),
    ]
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
}
