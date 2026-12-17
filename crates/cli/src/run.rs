use crate::args::Args;
use std::net::IpAddr;

/// Esegue la scansione e ritorna il codice di uscita.
pub async fn run(_args: Args) -> anyhow::Result<i32> {
    todo!()
}

fn resolve_targets(_args: &Args) -> anyhow::Result<Vec<IpAddr>> {
    todo!()
}
