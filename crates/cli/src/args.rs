use clap::{Parser, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum OutFormat {
    Csv,
    Json,
    Txt,
}

/// Scanner di rete in stile Angry IP Scanner.
#[derive(Debug, Parser)]
#[command(name = "netward", version, about)]
pub struct Args {
    /// Target: IP, range (a-b), CIDR o elenco separato da virgole.
    pub target: Option<String>,
    /// File con i target, uno per riga.
    #[arg(short = 'f', long)]
    pub file: Option<PathBuf>,
    /// Porte: elenco e intervalli, es. 22,80,443 oppure 1-1024.
    #[arg(short, long, default_value = "22,80,443")]
    pub ports: String,
    /// Disattiva il rilevamento degli host vivi via sonde TCP (solo ping ICMP).
    #[arg(long)]
    pub no_tcp_probe: bool,
    /// Porte usate dalle sonde di rilevamento TCP (stesso formato di --ports).
    #[arg(long, default_value = "80,443,22,445,139,135,3389,53,8080,5900,62078")]
    pub probe_ports: String,
    /// Tentativi extra di rilevamento per gli host che non rispondono
    /// (0 per disattivarli). I dispositivi in standby rispondono in modo
    /// intermittente con un ritardo di circa 2 secondi.
    #[arg(long, default_value_t = 2)]
    pub retries: u32,
    /// Finestra di ogni tentativo extra, in millisecondi.
    #[arg(long, default_value_t = 3000)]
    pub retry_timeout: u64,
    /// Disattiva il rilevamento degli host presenti tramite la tabella ARP.
    #[arg(long)]
    pub no_arp: bool,
    /// Tabella ARP da leggere da un file (output di `arp -an` oppure
    /// contenuto di /proc/net/arp) invece che dal sistema.
    #[arg(long, value_name = "PATH")]
    pub arp_file: Option<PathBuf>,
    /// Timeout per operazione, in millisecondi.
    #[arg(short, long, default_value_t = 1000)]
    pub timeout: u64,
    /// Numero massimo di host in parallelo.
    #[arg(long, default_value_t = 200)]
    pub threads: usize,
    /// File di output (formato dedotto dall'estensione, o da --format).
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    /// Formato di export (csv, json, txt).
    #[arg(long, value_enum)]
    pub format: Option<OutFormat>,
    /// Mostra anche gli host morti.
    #[arg(long)]
    pub show_dead: bool,
    /// Nessuna barra di avanzamento.
    #[arg(short, long)]
    pub quiet: bool,
    /// Lingua dei messaggi (per esempio: it, en). `overrides_with` su se
    /// stesso: con occorrenze ripetute vale l'ultima (T7.4), come nella
    /// ricerca manuale di `--lang` in main.rs.
    #[arg(long, value_name = "CODE", overrides_with = "lang")]
    pub lang: Option<String>,
}
