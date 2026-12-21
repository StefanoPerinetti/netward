use rustscan_core::{
    config::ScanConfig,
    fetcher::Fetcher,
    fetchers::{hostname::HostnameFetcher, ping::PingFetcher, ports::PortsFetcher},
    result::ScanEvent,
    scanner::start_scan,
    target::parse_targets,
};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.0/30".to_string());
    let targets = parse_targets(&input)?;
    println!("Target: {} indirizzi", targets.len());

    let config = ScanConfig {
        ports: vec![22, 80, 443, 8000],
        ..ScanConfig::default()
    };
    // Il ping deve essere sempre il primo fetcher.
    let fetchers: Vec<Arc<dyn Fetcher>> = vec![
        Arc::new(PingFetcher),
        Arc::new(HostnameFetcher),
        Arc::new(PortsFetcher::new()),
    ];

    let mut handle = start_scan(targets, config, fetchers);
    let cancel = handle.cancel.clone();

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("Ctrl-C: cancellazione...");
                cancel.cancel();
            }
            event = handle.events.recv() => match event {
                Some(ScanEvent::HostDone(r)) => println!("{} -> {:?}", r.ip, r.values),
                Some(ScanEvent::Progress { done, total }) => println!("[{done}/{total}]"),
                Some(ScanEvent::Finished) | None => break,
                Some(_) => {}
            }
        }
    }
    Ok(())
}
