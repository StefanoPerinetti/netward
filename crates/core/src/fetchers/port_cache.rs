//! Cache delle scansioni porte condivisa tra i fetcher.
//!
//! Il fetcher `ports` registra l'esito della scansione (porte aperte o
//! fallimento); il fetcher `banner` la consuma per sondata solo le porte gia
//! note, evitando connessioni ripetute. La cache e condivisa via `Arc`.
//!
//! Il lock (`std::sync::Mutex`) dura solo il tempo dell'operazione: non deve
//! mai essere tenuto durante un `.await`. Un lock avvelenato non fa panic:
//! `record` non fa nulla e `take` ritorna `None`.

use std::{collections::HashMap, net::IpAddr, sync::Mutex};

/// Esito della scansione porte di un host, memorizzato in `PortCache`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortScan {
    /// Porte aperte rilevate (risultato affidabile), in ordine crescente.
    Open(Vec<u16>),
    /// Scansione non affidabile (es. file descriptor esauriti): il dato non
    /// va usato.
    Failed,
}

/// Cache delle scansioni porte, indicizzata per IP. Condivisa via `Arc`
/// tra `PortsFetcher` e `BannerFetcher`.
#[derive(Default)]
pub struct PortCache {
    map: Mutex<HashMap<IpAddr, PortScan>>,
}

impl PortCache {
    /// Crea una cache vuota.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registra l'esito della scansione per `ip`, sovrascrivendo una voce
    /// precedente. Con lock avvelenato non fa nulla (nessun panic).
    pub fn record(&self, ip: IpAddr, scan: PortScan) {
        if let Ok(mut map) = self.map.lock() {
            map.insert(ip, scan);
        }
    }

    /// Rimuove e restituisce la voce per `ip`. Con lock avvelenato ritorna
    /// `None` (nessun panic).
    pub fn take(&self, ip: IpAddr) -> Option<PortScan> {
        self.map.lock().ok()?.remove(&ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn new_e_default_sono_vuoti() {
        let ip = IpAddr::from([127, 0, 0, 1]);
        assert_eq!(PortCache::new().take(ip), None);
        let cache = PortCache::default();
        cache.record(ip, PortScan::Failed);
        assert_eq!(cache.take(ip), Some(PortScan::Failed));
    }

    #[test]
    fn record_poi_take_rimuove_la_voce() {
        let cache = PortCache::new();
        let ip = IpAddr::from([192, 168, 1, 1]);
        cache.record(ip, PortScan::Open(vec![22, 80]));
        assert_eq!(cache.take(ip), Some(PortScan::Open(vec![22, 80])));
        // Seconda take: la voce e stata rimossa.
        assert_eq!(cache.take(ip), None);
    }

    #[test]
    fn host_diversi_non_si_mescolano() {
        let cache = PortCache::new();
        let a = IpAddr::from([10, 0, 0, 1]);
        let b = IpAddr::from([10, 0, 0, 2]);
        cache.record(a, PortScan::Open(vec![22]));
        cache.record(b, PortScan::Failed);
        assert_eq!(cache.take(a), Some(PortScan::Open(vec![22])));
        assert_eq!(cache.take(b), Some(PortScan::Failed));
        assert_eq!(cache.take(IpAddr::from([10, 0, 0, 3])), None);
    }

    #[test]
    fn thread_concorrenti_nessuna_perdita() {
        // 8 thread x 100 IP, ognuno con un proprio intervallo di indirizzi:
        // nessuna voce deve andare persa.
        let cache = Arc::new(PortCache::new());
        let mut handles = Vec::new();
        for t in 0u8..8 {
            let cache = Arc::clone(&cache);
            handles.push(std::thread::spawn(move || {
                for i in 0u8..100 {
                    let ip = IpAddr::from([10, 0, t, i]);
                    cache.record(ip, PortScan::Open(vec![t as u16 * 100 + i as u16]));
                }
            }));
        }
        for h in handles {
            h.join().expect("thread di test");
        }
        for t in 0u8..8 {
            for i in 0u8..100 {
                let ip = IpAddr::from([10, 0, t, i]);
                let expected = PortScan::Open(vec![t as u16 * 100 + i as u16]);
                assert_eq!(cache.take(ip), Some(expected), "voce persa per {ip}");
            }
        }
    }
}
