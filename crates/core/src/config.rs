use serde::{Deserialize, Serialize};

/// Configurazione di una scansione.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    /// Numero massimo di host elaborati in parallelo.
    pub max_concurrency: usize,
    /// Timeout per singola operazione, in millisecondi.
    pub timeout_ms: u64,
    /// Porte TCP da controllare.
    pub ports: Vec<u16>,
    /// Se true, gli host morti non passano agli altri fetcher.
    pub skip_dead_hosts: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_concurrency: 200,
            timeout_ms: 1000,
            ports: vec![22, 80, 443],
            skip_dead_hosts: true,
        }
    }
}
