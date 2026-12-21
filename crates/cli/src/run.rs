use crate::args::Args;
use crate::output;
use crate::ports_arg::parse_ports;
use anyhow::bail;
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use rustscan_core::{
    config::ScanConfig, fetchers::default_fetchers, limits, result::ScanEvent, scanner::start_scan,
    target::parse_targets,
};
use std::net::IpAddr;
use std::time::Instant;

/// Esegue la scansione e ritorna il codice di uscita.
/// 0 se completata; 130 se interrotta con Ctrl-C, in quel caso vengono
/// comunque stampati i risultati parziali raccolti fino alla cancellazione.
pub async fn run(args: Args) -> anyhow::Result<i32> {
    let targets = resolve_targets(&args)?;
    let ports = parse_ports(&args.ports)?;
    // Il formato di export viene risolto prima di avviare la scansione:
    // estensione sconosciuta e nessun --format devono fallire subito.
    let export_format = match &args.output {
        Some(path) => Some(output::detect_format(path, args.format)?),
        None => None,
    };
    let config = ScanConfig {
        max_concurrency: args.threads,
        timeout_ms: args.timeout,
        ports,
        ..ScanConfig::default()
    };
    // default_fetchers garantisce che il ping sia sempre il primo (vedi SPEC).
    let fetchers = default_fetchers();

    // Avviso di concorrenza ridotta per il limite di file aperti: il
    // tracing::warn! del core non e visibile (manca un subscriber), quindi
    // lo si riporta su stderr (soppresso con --quiet).
    let limit = limits::current_fd_limit().unwrap_or(256);
    let effective = limits::safe_concurrency(config.max_concurrency, limit, config.ports.len());
    if let Some(msg) = output::concurrency_warning(config.max_concurrency, effective, limit) {
        if !args.quiet {
            eprintln!("{msg}");
        }
    }

    let total = targets.len();
    let mut handle = start_scan(targets, config, fetchers);
    let progress = build_progress(total, args.quiet);
    let started = Instant::now();

    let mut results = Vec::new();
    let mut cancelled = false;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c(), if !cancelled => {
                cancelled = true;
                eprintln!("Ctrl-C: cancellazione in corso...");
                handle.cancel.cancel();
            }
            event = handle.events.recv() => match event {
                Some(ScanEvent::HostDone(result)) => results.push(result),
                Some(ScanEvent::Progress { done, .. }) => progress.set_position(done as u64),
                Some(ScanEvent::Finished) | None => break,
                Some(_) => {}
            }
        }
    }
    progress.finish_and_clear();

    results.sort_by_key(|result| result.ip);
    output::print_table(&results, args.show_dead);
    output::print_summary(&results, started.elapsed());
    // Il file di output viene creato solo ora, a scansione finita o
    // interrotta; contiene tutti gli host (vivi e morti) ordinati per IP.
    if let (Some(path), Some(format)) = (&args.output, export_format) {
        output::save_results(&results, format, path)?;
    }
    Ok(i32::from(cancelled))
}

/// Crea la barra di avanzamento su stderr; nascosta se `quiet` e true.
fn build_progress(total: usize, quiet: bool) -> ProgressBar {
    let target = if quiet {
        ProgressDrawTarget::hidden()
    } else {
        ProgressDrawTarget::stderr()
    };
    let progress = ProgressBar::with_draw_target(Some(total as u64), target);
    let style = ProgressStyle::default_bar()
        .template("{spinner:.green} [{bar:.cyan/blue}] {pos}/{len} host ({elapsed_precise})");
    if let Ok(style) = style {
        progress.set_style(style);
    }
    progress
}

/// Risolve i target della scansione: concatena il target posizionale con
/// il contenuto del file indicato da --file (un target per riga) e li
/// interpreta tramite rustscan_core::target::parse_targets.
/// Errore se non e presente ne un target ne un file, o se il risultato
/// non contiene alcun indirizzo.
fn resolve_targets(args: &Args) -> anyhow::Result<Vec<IpAddr>> {
    if args.target.is_none() && args.file.is_none() {
        bail!("specificare un target o --file");
    }
    let mut input = String::new();
    if let Some(target) = &args.target {
        input.push_str(target);
        input.push('\n');
    }
    if let Some(path) = &args.file {
        let content = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("impossibile leggere {}: {e}", path.display()))?;
        input.push_str(&content);
        input.push('\n');
    }
    let targets = parse_targets(&input)?;
    if targets.is_empty() {
        bail!("specificare un target o --file");
    }
    Ok(targets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::Ipv4Addr;
    use std::path::Path;

    fn ip(octets: [u8; 4]) -> IpAddr {
        IpAddr::from(Ipv4Addr::from(octets))
    }

    /// Costruisce Args con solo i campi rilevanti per resolve_targets.
    fn args_with(target: Option<&str>, file: Option<&Path>) -> Args {
        Args {
            target: target.map(str::to_owned),
            file: file.map(Path::to_path_buf),
            ports: "22,80,443".to_string(),
            timeout: 1000,
            threads: 200,
            output: None,
            format: None,
            show_dead: false,
            quiet: false,
        }
    }

    /// Crea un file temporaneo con il contenuto indicato.
    fn temp_file_with(content: &str) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().expect("creazione temp file");
        file.write_all(content.as_bytes())
            .expect("scrittura temp file");
        file
    }

    #[test]
    fn solo_target_posizionale() {
        let args = args_with(Some("10.0.0.1"), None);
        assert_eq!(resolve_targets(&args).expect("ok"), vec![ip([10, 0, 0, 1])]);
    }

    #[test]
    fn solo_file_con_target() {
        let file = temp_file_with("10.0.0.1\n10.0.0.2\n# commento\n");
        let args = args_with(None, Some(file.path()));
        assert_eq!(
            resolve_targets(&args).expect("ok"),
            vec![ip([10, 0, 0, 1]), ip([10, 0, 0, 2])]
        );
    }

    #[test]
    fn target_posizionale_e_file_concatenati() {
        let file = temp_file_with("10.0.0.2,10.0.0.3");
        let args = args_with(Some("10.0.0.1"), Some(file.path()));
        assert_eq!(
            resolve_targets(&args).expect("ok"),
            vec![ip([10, 0, 0, 1]), ip([10, 0, 0, 2]), ip([10, 0, 0, 3])]
        );
    }

    #[test]
    fn nessun_target_ne_file_errore() {
        let args = args_with(None, None);
        let err = resolve_targets(&args).expect_err("deve fallire");
        assert!(
            err.to_string().contains("specificare un target o --file"),
            "messaggio: {err}"
        );
    }

    #[test]
    fn file_inesistente_errore() {
        let args = args_with(
            None,
            Some(Path::new("/tmp/definitely-missing-rustscan-file")),
        );
        assert!(resolve_targets(&args).is_err());
    }

    #[test]
    fn file_senza_target_validi_errore() {
        let file = temp_file_with("# solo commenti\n\n");
        let args = args_with(None, Some(file.path()));
        let err = resolve_targets(&args).expect_err("deve fallire");
        assert!(
            err.to_string().contains("specificare un target o --file"),
            "messaggio: {err}"
        );
    }

    /// Args completa per la scansione di un singolo host in modalita quiet.
    fn args_for(target: &str) -> Args {
        Args {
            target: Some(target.to_string()),
            file: None,
            ports: "22,80,443".to_string(),
            timeout: 500,
            threads: 4,
            output: None,
            format: None,
            show_dead: false,
            quiet: true,
        }
    }

    #[tokio::test]
    async fn scansione_di_localhost_riesce() {
        let code = run(args_for("127.0.0.1"))
            .await
            .expect("la scansione non deve fallire");
        assert_eq!(code, 0, "scansione completata senza cancellazione");
    }

    /// Args completa con file di output in formato dedotto dall'estensione.
    fn args_for_output(target: &str, output: &Path) -> Args {
        Args {
            output: Some(output.to_path_buf()),
            ..args_for(target)
        }
    }

    #[tokio::test]
    async fn scansione_con_output_scrive_il_file_csv() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("risultati.csv");
        let code = run(args_for_output("127.0.0.1", &path))
            .await
            .expect("la scansione non deve fallire");
        assert_eq!(code, 0);
        let content = std::fs::read_to_string(&path).expect("file creato a scansione finita");
        assert!(
            content.starts_with("ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner\n"),
            "intestazione CSV: {content}"
        );
        assert!(content.contains("127.0.0.1"), "host presente: {content}");
    }

    #[tokio::test]
    async fn output_con_estensione_sconosciuta_errore_prima_della_scansione() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("risultati.xyz");
        let err = run(args_for_output("127.0.0.1", &path))
            .await
            .expect_err("estensione sconosciuta senza --format");
        assert!(err.to_string().contains("--format"), "messaggio: {err}");
        assert!(
            !path.exists(),
            "il file non deve essere creato se il formato non e valido"
        );
    }
}
