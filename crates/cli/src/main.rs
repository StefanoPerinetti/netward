mod args;
mod output;
mod ports_arg;
mod run;

use clap::Parser;

#[tokio::main]
async fn main() {
    // Alza il limite di file descriptor prima di qualsiasi altra operazione:
    // un fallimento non e fatale, la scansione ridurra la concorrenza.
    let _ = rustscan_core::limits::raise_fd_limit();
    let args = args::Args::parse();
    match run::run(args).await {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("errore: {e:#}");
            std::process::exit(1);
        }
    }
}
