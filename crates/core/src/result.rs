use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::IpAddr};

/// Valore prodotto da un fetcher.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum FetchValue {
    /// Host raggiungibile, con tempo di risposta in millisecondi.
    Alive { rtt_ms: u32 },
    /// Host non raggiungibile.
    Dead,
    /// Hostname risolto (None se assente).
    Hostname(Option<String>),
    /// Porte TCP aperte, in ordine crescente.
    OpenPorts(Vec<u16>),
    /// Testo generico (banner, vendor, ecc.).
    Text(String),
    /// Dato non disponibile su questo sistema.
    NotAvailable,
    /// Errore del fetcher.
    Error(String),
}

/// Risultato completo per un host. La chiave e il nome del fetcher.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostResult {
    pub ip: IpAddr,
    pub values: BTreeMap<String, FetchValue>,
}

impl HostResult {
    /// True se il fetcher "ping" ha riportato Alive.
    pub fn is_alive(&self) -> bool {
        matches!(self.values.get("ping"), Some(FetchValue::Alive { .. }))
    }
}

/// Eventi emessi dallo scanner.
#[derive(Debug, Clone)]
pub enum ScanEvent {
    HostStarted(IpAddr),
    HostDone(HostResult),
    Progress { done: usize, total: usize },
    Finished,
}
