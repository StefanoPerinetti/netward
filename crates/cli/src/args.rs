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
#[command(name = "rustscan-ip", version, about)]
pub struct Args {
    /// Target: IP, range (a-b), CIDR o elenco separato da virgole.
    pub target: Option<String>,
    /// File con i target, uno per riga.
    #[arg(short = 'f', long)]
    pub file: Option<PathBuf>,
    /// Porte: elenco e intervalli, es. 22,80,443 oppure 1-1024.
    #[arg(short, long, default_value = "22,80,443")]
    pub ports: String,
    /// Timeout per operazione, in millisecondi.
    #[arg(short, long, default_value_t = 1000)]
    pub timeout: u64,
    /// Numero massimo di host in parallelo.
    #[arg(long, default_value_t = 200)]
    pub threads: usize,
    /// File di output (formato dedotto dall'estensione, o da --format).
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    #[arg(long, value_enum)]
    pub format: Option<OutFormat>,
    /// Mostra anche gli host morti.
    #[arg(long)]
    pub show_dead: bool,
    /// Nessuna barra di avanzamento.
    #[arg(short, long)]
    pub quiet: bool,
}
