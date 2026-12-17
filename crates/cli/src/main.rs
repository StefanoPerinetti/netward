#![allow(unused, dead_code)]
mod args;
mod output;
mod ports_arg;
mod run;

use clap::Parser;

#[tokio::main]
async fn main() {
    let args = args::Args::parse();
    match run::run(args).await {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("errore: {e:#}");
            std::process::exit(1);
        }
    }
}
