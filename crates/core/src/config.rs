use serde::{Deserialize, Serialize};

/// Valore predefinito di `tcp_probe`: il rilevamento TCP e attivo.
fn default_tcp_probe() -> bool {
    true
}

/// Valore predefinito di `probe_ports`: porte comuni usate per il
/// rilevamento degli host vivi via TCP.
fn default_probe_ports() -> Vec<u16> {
    vec![80, 443, 22, 445, 139, 135, 3389, 53, 8080, 5900, 62078]
}

/// Valore predefinito di `retries`: due tentativi extra per gli host che
/// non rispondono al primo tentativo.
fn default_retries() -> u32 {
    2
}

/// Valore predefinito di `retry_timeout_ms`: finestra di ogni tentativo
/// extra, abbastanza larga da catturare i dispositivi in standby che
/// rispondono in modo intermittente con un ritardo di circa 2 secondi.
fn default_retry_timeout_ms() -> u64 {
    3000
}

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
    /// Se true, il rilevamento degli host vivi usa anche sonde TCP sulle
    /// porte di `probe_ports`, in parallelo al ping ICMP.
    #[serde(default = "default_tcp_probe")]
    pub tcp_probe: bool,
    /// Porte usate dalle sonde di rilevamento TCP.
    #[serde(default = "default_probe_ports")]
    pub probe_ports: Vec<u16>,
    /// Tentativi EXTRA dopo il primo per gli host rimasti senza risposta
    /// (0 per disattivarli). I dispositivi in standby rispondono in modo
    /// intermittente con un ritardo di circa 2 secondi: un solo tentativo
    /// non basta per un elenco dei vivi il piu completo possibile.
    #[serde(default = "default_retries")]
    pub retries: u32,
    /// Finestra di ogni tentativo extra, in millisecondi.
    #[serde(default = "default_retry_timeout_ms")]
    pub retry_timeout_ms: u64,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_concurrency: 200,
            timeout_ms: 1000,
            ports: vec![22, 80, 443],
            skip_dead_hosts: true,
            tcp_probe: true,
            probe_ports: default_probe_ports(),
            retries: default_retries(),
            retry_timeout_ms: default_retry_timeout_ms(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Valori di default: rilevamento TCP attivo con la lista di porte
    /// standard di rilevamento.
    #[test]
    fn valori_di_default() {
        let config = ScanConfig::default();
        assert!(config.tcp_probe, "il rilevamento TCP e attivo di default");
        assert_eq!(
            config.probe_ports,
            vec![80, 443, 22, 445, 139, 135, 3389, 53, 8080, 5900, 62078]
        );
    }

    /// Configurazione vecchia (senza i due campi nuovi): si deserializza
    /// comunque e i campi mancanti prendono i valori di default.
    #[test]
    fn json_senza_campi_nuovi_usa_i_default() {
        let json = r#"{
            "max_concurrency": 10,
            "timeout_ms": 500,
            "ports": [22],
            "skip_dead_hosts": false
        }"#;
        let config: ScanConfig = serde_json::from_str(json).expect("deserializzazione");
        assert!(config.tcp_probe);
        assert_eq!(config.probe_ports, ScanConfig::default().probe_ports);
        assert_eq!(config.max_concurrency, 10);
        assert!(!config.skip_dead_hosts);
    }

    /// Configurazione con i campi nuovi espliciti: i valori sono rispettati.
    #[test]
    fn json_con_campi_nuovi_rispetta_i_valori() {
        let json = r#"{
            "max_concurrency": 10,
            "timeout_ms": 500,
            "ports": [22],
            "skip_dead_hosts": false,
            "tcp_probe": false,
            "probe_ports": [80]
        }"#;
        let config: ScanConfig = serde_json::from_str(json).expect("deserializzazione");
        assert!(!config.tcp_probe);
        assert_eq!(config.probe_ports, vec![80]);
    }

    /// Default dei campi dei tentativi extra: 2 tentativi con finestra
    /// di 3000 ms ciascuno.
    #[test]
    fn default_dei_campi_dei_tentativi_extra() {
        let config = ScanConfig::default();
        assert_eq!(config.retries, 2, "due tentativi extra di default");
        assert_eq!(config.retry_timeout_ms, 3000, "finestra di 3000 ms");
    }

    /// Configurazione senza i campi dei tentativi extra: si deserializza
    /// comunque e i campi mancanti prendono i valori di default.
    #[test]
    fn json_senza_campi_tentativi_extra_usa_i_default() {
        let json = r#"{
            "max_concurrency": 10,
            "timeout_ms": 500,
            "ports": [22],
            "skip_dead_hosts": false
        }"#;
        let config: ScanConfig = serde_json::from_str(json).expect("deserializzazione");
        assert_eq!(config.retries, 2);
        assert_eq!(config.retry_timeout_ms, 3000);
    }

    /// Configurazione con i campi dei tentativi extra espliciti: i valori
    /// sono rispettati (0 disattiva i tentativi extra).
    #[test]
    fn json_con_campi_tentativi_extra_rispetta_i_valori() {
        let json = r#"{
            "max_concurrency": 10,
            "timeout_ms": 500,
            "ports": [22],
            "skip_dead_hosts": false,
            "retries": 0,
            "retry_timeout_ms": 1500
        }"#;
        let config: ScanConfig = serde_json::from_str(json).expect("deserializzazione");
        assert_eq!(config.retries, 0);
        assert_eq!(config.retry_timeout_ms, 1500);
    }
}
