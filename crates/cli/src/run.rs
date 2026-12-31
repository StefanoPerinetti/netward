use crate::args::Args;
use crate::output;
use crate::ports_arg::parse_ports;
use anyhow::bail;
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use netward_core::{
    config::ScanConfig, fetchers::default_fetchers, i18n, limits, result::ScanEvent,
    scanner::start_scan, target::parse_targets,
};
use std::io::{IsTerminal, Read};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// Esegue la scansione e ritorna il codice di uscita.
/// 0 se completata; 130 se interrotta con Ctrl-C, in quel caso vengono
/// comunque stampati i risultati parziali raccolti fino alla cancellazione.
pub async fn run(args: Args) -> anyhow::Result<i32> {
    let targets = resolve_targets(&args)?;
    let ports = parse_ports(&args.ports)?;
    let probe_ports = parse_probe_ports(&args.probe_ports)?;
    // Timeout e thread vengono validati prima di avviare la scansione:
    // valori non sensati devono fallire subito, senza perdere risultati.
    validate_numbers(args.timeout, args.threads).map_err(anyhow::Error::msg)?;
    validate_retry_timeout(args.retry_timeout).map_err(anyhow::Error::msg)?;
    // `--arp-file -` reads the ARP table from stdin: read synchronously,
    // once, before the scan starts (a real terminal would wait forever
    // for input). On success only one of the two fields is set.
    let mut arp_file = args.arp_file.clone();
    let mut arp_text = None;
    if arp_file.as_deref() == Some(Path::new("-")) {
        let is_terminal = std::io::stdin().is_terminal();
        let text =
            read_arp_stdin(std::io::stdin().lock(), is_terminal).map_err(anyhow::Error::msg)?;
        arp_file = None;
        arp_text = Some(Arc::from(text));
    }
    // Il file della tabella ARP viene verificato prima di avviare la
    // scansione: un percorso inesistente o non leggibile deve fallire
    // subito, senza perdere risultati.
    if let Some(path) = &arp_file {
        check_arp_file(path).map_err(anyhow::Error::msg)?;
    }
    // Il formato di export viene risolto prima di avviare la scansione:
    // estensione sconosciuta e nessun --format devono fallire subito.
    let export_format = match &args.output {
        Some(path) => Some(output::detect_format(path, args.format)?),
        None => None,
    };
    // Il file di output viene verificato prima di avviare la scansione:
    // cartella superiore inesistente o file non scrivibile devono fallire
    // subito, senza perdere i risultati a scansione finita.
    if let Some(path) = &args.output {
        check_output_path(path).map_err(anyhow::Error::msg)?;
    }
    let config = ScanConfig {
        max_concurrency: args.threads,
        timeout_ms: args.timeout,
        ports,
        tcp_probe: !args.no_tcp_probe,
        probe_ports,
        retries: args.retries,
        retry_timeout_ms: args.retry_timeout,
        arp_detect: !args.no_arp,
        arp_file,
        arp_text,
        ..ScanConfig::default()
    };
    // default_fetchers garantisce che il ping sia sempre il primo (vedi SPEC).
    let fetchers = default_fetchers();

    // Avviso di concorrenza ridotta per il limite di file aperti: il
    // tracing::warn! del core non e visibile (manca un subscriber), quindi
    // lo si riporta su stderr (soppresso con --quiet).
    let limit = limits::effective_fd_limit();
    let probe_fds = if config.tcp_probe {
        config.probe_ports.len()
    } else {
        0
    };
    let effective = limits::safe_concurrency(
        config.max_concurrency,
        limit,
        config.ports.len().max(probe_fds),
    );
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
                eprintln!("{}", i18n::tr("cli_ctrl_c"));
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
    // Se stdout e una pipe chiusa (es. `| head -1`) la scrittura fallisce
    // con BrokenPipe: si esce con codice 0, senza messaggi ne panic.
    if !output::print_table(&results, args.show_dead) {
        return Ok(0);
    }
    output::print_summary(&results, started.elapsed());
    // Il file di output viene creato solo ora, a scansione finita o
    // interrotta; contiene tutti gli host (vivi e morti) ordinati per IP.
    if let (Some(path), Some(format)) = (&args.output, export_format) {
        output::save_results(&results, format, path)?;
    }
    // 130 e il codice convenzionale per l'interruzione da Ctrl-C (vedi SPEC).
    Ok(if cancelled { 130 } else { 0 })
}

/// Verifica che il percorso di output sia utilizzabile prima di avviare la
/// scansione: la cartella superiore deve esistere ed essere una directory e
/// il file deve poter essere aperto in scrittura SENZA troncamento
/// (create + write, senza truncate). Se il file non esisteva ed e stato
/// creato solo per la prova, viene rimosso prima di restituire.
fn check_output_path(path: &Path) -> Result<(), String> {
    // Un percorso senza componente di directory ("out.csv") si riferisce
    // alla directory corrente.
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        return Err(i18n::tr_args(
            "cli_err_dir_not_exists",
            &[("dir", &parent.display().to_string())],
        ));
    }
    let existed = path.exists();
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        // Esplicito: il file NON deve essere troncato dalla verifica.
        .truncate(false)
        .open(path)
        .map_err(|e| {
            i18n::tr_args(
                "cli_err_open_output",
                &[
                    ("path", &path.display().to_string()),
                    ("error", &e.to_string()),
                ],
            )
        })?;
    if !existed {
        // Il file e stato creato solo per la prova: lo si rimuove cosi
        // l'eventuale scansione successiva parte da un percorso pulito.
        drop(file);
        let _ = std::fs::remove_file(path);
    }
    Ok(())
}

/// Valida i valori numerici prima di avviare la scansione: il timeout deve
/// essere almeno 1 ms e il numero di thread almeno 1.
fn validate_numbers(timeout_ms: u64, threads: usize) -> Result<(), String> {
    if timeout_ms < 1 {
        return Err(i18n::tr("cli_err_timeout_min"));
    }
    if threads < 1 {
        return Err(i18n::tr("cli_err_threads_min"));
    }
    Ok(())
}

/// Valida la finestra dei tentativi extra (--retry-timeout): 0 viene
/// rifiutato con un messaggio nella lingua in uso, prima di avviare la
/// scansione.
fn validate_retry_timeout(retry_timeout_ms: u64) -> Result<(), String> {
    if retry_timeout_ms < 1 {
        return Err(i18n::tr("cli_err_retry_timeout_min"));
    }
    Ok(())
}

/// Verifica che il file della tabella ARP (--arp-file) sia presente e
/// leggibile prima di avviare la scansione: un percorso inesistente, non
/// leggibile o non regolare deve fallire subito, con un messaggio nella
/// lingua in uso.
fn check_arp_file(path: &Path) -> Result<(), String> {
    let metadata = std::fs::metadata(path).map_err(|_| {
        i18n::tr_args(
            "cli_err_arp_missing",
            &[("path", &path.display().to_string())],
        )
    })?;
    if !metadata.is_file() {
        return Err(i18n::tr_args(
            "cli_err_arp_not_file",
            &[("path", &path.display().to_string())],
        ));
    }
    std::fs::File::open(path).map_err(|e| {
        i18n::tr_args(
            "cli_err_read_file",
            &[
                ("path", &path.display().to_string()),
                ("error", &e.to_string()),
            ],
        )
    })?;
    Ok(())
}

/// Maximum number of bytes read from stdin for the ARP table (1 MiB),
/// the same limit as the system `arp` output (T8.4-bis).
const MAX_ARP_STDIN_BYTES: u64 = 1024 * 1024;

/// Reads the ARP table from stdin (`--arp-file -`, T8.4-bis): synchronous,
/// once, before the scan starts. `is_terminal` tells whether stdin is a
/// terminal: in that case reading would wait forever for user input, so
/// it is an immediate error. At most 1 MiB (`Read::take`); empty or
/// whitespace-only content is an error (almost certainly a user mistake,
/// e.g. `arp` that sees an empty table); non-UTF-8 content is converted
/// lossily. The errors are translated messages.
fn read_arp_stdin(input: impl Read, is_terminal: bool) -> Result<String, String> {
    if is_terminal {
        return Err(i18n::tr("cli_err_arp_stdin_terminal"));
    }
    let mut buffer = Vec::new();
    input
        .take(MAX_ARP_STDIN_BYTES + 1)
        .read_to_end(&mut buffer)
        .map_err(|e| i18n::tr_args("cli_err_arp_stdin_read", &[("error", &e.to_string())]))?;
    if buffer.len() as u64 > MAX_ARP_STDIN_BYTES {
        return Err(i18n::tr("cli_err_arp_stdin_too_big"));
    }
    let text = String::from_utf8_lossy(&buffer).into_owned();
    if text.trim().is_empty() {
        return Err(i18n::tr("cli_err_arp_stdin_empty"));
    }
    Ok(text)
}

/// Interpreta le porte di rilevamento TCP (--probe-ports): stesso formato di
/// --ports, ma una lista vuota viene rifiutata con un messaggio nella lingua
/// in uso.
fn parse_probe_ports(spec: &str) -> anyhow::Result<Vec<u16>> {
    let ports = parse_ports(spec).map_err(|e| {
        anyhow::anyhow!(i18n::tr_args(
            "cli_err_probe_ports_invalid",
            &[("error", &e.to_string())]
        ))
    })?;
    if ports.is_empty() {
        bail!("{}", i18n::tr("cli_err_probe_ports_empty"));
    }
    Ok(ports)
}

/// Crea la barra di avanzamento su stderr; nascosta se `quiet` e true.
fn build_progress(total: usize, quiet: bool) -> ProgressBar {
    let target = if quiet {
        ProgressDrawTarget::hidden()
    } else {
        ProgressDrawTarget::stderr()
    };
    let progress = ProgressBar::with_draw_target(Some(total as u64), target);
    // Il template resta in codice; solo la parola "host" viene dalla lingua
    // in uso (T7.4). Le graffe di indicatif sono raddoppiate per format!.
    let unit = i18n::tr("cli_progress_unit");
    let template = format!(
        "{{spinner:.green}} [{{bar:.cyan/blue}}] {{pos}}/{{len}} {unit} ({{elapsed_precise}})"
    );
    let style = ProgressStyle::default_bar().template(&template);
    if let Ok(style) = style {
        progress.set_style(style);
    }
    progress
}

/// Risolve i target della scansione: concatena il target posizionale con
/// il contenuto del file indicato da --file (un target per riga) e li
/// interpreta tramite netward_core::target::parse_targets.
/// Errore se non e presente ne un target ne un file, o se il risultato
/// non contiene alcun indirizzo.
fn resolve_targets(args: &Args) -> anyhow::Result<Vec<IpAddr>> {
    if args.target.is_none() && args.file.is_none() {
        bail!("{}", i18n::tr("cli_err_need_target"));
    }
    let mut input = String::new();
    if let Some(target) = &args.target {
        input.push_str(target);
        input.push('\n');
    }
    if let Some(path) = &args.file {
        let content = std::fs::read_to_string(path).map_err(|e| {
            anyhow::anyhow!(i18n::tr_args(
                "cli_err_read_file",
                &[
                    ("path", &path.display().to_string()),
                    ("error", &e.to_string())
                ],
            ))
        })?;
        input.push_str(&content);
        input.push('\n');
    }
    // L'errore del core (CoreError) viene tradotto nella lingua in uso
    // (T7.3) prima di diventare anyhow::Error.
    let targets = parse_targets(&input).map_err(|e| anyhow::anyhow!(i18n::describe_error(&e)))?;
    if targets.is_empty() {
        bail!("{}", i18n::tr("cli_err_need_target"));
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
            no_tcp_probe: false,
            probe_ports: "80,443,22".to_string(),
            retries: 2,
            retry_timeout: 3000,
            no_arp: false,
            arp_file: None,
            timeout: 1000,
            threads: 200,
            output: None,
            format: None,
            show_dead: false,
            quiet: false,
            lang: None,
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
        i18n::with_language("it", || {
            let args = args_with(None, None);
            let err = resolve_targets(&args).expect_err("deve fallire");
            assert!(
                err.to_string().contains("specificare un target o --file"),
                "messaggio: {err}"
            );
        });
    }

    #[test]
    fn file_inesistente_errore() {
        let args = args_with(
            None,
            Some(Path::new("/tmp/definitely-missing-netward-file")),
        );
        assert!(resolve_targets(&args).is_err());
    }

    #[test]
    fn file_senza_target_validi_errore() {
        i18n::with_language("it", || {
            let file = temp_file_with("# solo commenti\n\n");
            let args = args_with(None, Some(file.path()));
            let err = resolve_targets(&args).expect_err("deve fallire");
            assert!(
                err.to_string().contains("specificare un target o --file"),
                "messaggio: {err}"
            );
        });
    }

    /// Args completa per la scansione di un singolo host in modalita quiet.
    fn args_for(target: &str) -> Args {
        Args {
            target: Some(target.to_string()),
            file: None,
            ports: "22,80,443".to_string(),
            no_tcp_probe: false,
            probe_ports: "80,443,22".to_string(),
            retries: 2,
            retry_timeout: 3000,
            no_arp: false,
            arp_file: None,
            timeout: 500,
            threads: 4,
            output: None,
            format: None,
            show_dead: false,
            quiet: true,
            lang: None,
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

    /// Cartella superiore inesistente: errore con messaggio nella lingua in
    /// uso (qui italiano).
    #[test]
    fn check_output_path_cartella_inesistente_errore() {
        i18n::with_language("it", || {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("manca").join("out.csv");
            let err = check_output_path(&path).expect_err("deve fallire");
            assert!(err.contains("non esiste"), "messaggio: {err}");
        });
    }

    /// Un percorso che e una directory non puo essere usato come file.
    #[test]
    fn check_output_path_directory_errore() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("out.csv");
        std::fs::create_dir(&path).expect("creazione directory");
        assert!(check_output_path(&path).is_err());
    }

    /// File nuovo in cartella esistente: ok e nessun file residuo.
    #[test]
    fn check_output_path_file_nuovo_ok_e_nessun_residuo() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("out.csv");
        check_output_path(&path).expect("percorso valido");
        assert!(
            !path.exists(),
            "il file creato per la prova deve essere rimosso"
        );
    }

    /// File esistente: ok e il contenuto non viene modificato (niente truncate).
    #[test]
    fn check_output_path_file_esistente_ok_contenuto_intatto() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("out.csv");
        std::fs::write(&path, "vecchio contenuto").expect("scrittura file");
        check_output_path(&path).expect("percorso valido");
        let content = std::fs::read_to_string(&path).expect("lettura file");
        assert_eq!(content, "vecchio contenuto");
    }

    /// Valori numerici validi: nessun errore.
    #[test]
    fn validate_numbers_valori_validi() {
        assert!(validate_numbers(1, 1).is_ok());
        assert!(validate_numbers(1000, 200).is_ok());
    }

    /// Timeout pari a 0: errore con il messaggio previsto, in italiano e in
    /// inglese.
    #[test]
    fn validate_numbers_timeout_zero_errore() {
        i18n::with_language("it", || {
            let err = validate_numbers(0, 10).expect_err("deve fallire");
            assert_eq!(err, "il timeout deve essere almeno 1 ms");
        });
        i18n::with_language("en", || {
            let err = validate_numbers(0, 10).expect_err("deve fallire");
            assert_eq!(err, "timeout must be at least 1 ms");
        });
    }

    /// Thread pari a 0: errore con il messaggio previsto, in italiano e in
    /// inglese.
    #[test]
    fn validate_numbers_threads_zero_errore() {
        i18n::with_language("it", || {
            let err = validate_numbers(1000, 0).expect_err("deve fallire");
            assert_eq!(err, "i thread devono essere almeno 1");
        });
        i18n::with_language("en", || {
            let err = validate_numbers(1000, 0).expect_err("deve fallire");
            assert_eq!(err, "threads must be at least 1");
        });
    }

    /// Finestra dei tentativi extra valida: nessun errore.
    #[test]
    fn validate_retry_timeout_valori_validi() {
        assert!(validate_retry_timeout(1).is_ok());
        assert!(validate_retry_timeout(3000).is_ok());
    }

    /// Finestra dei tentativi extra pari a 0: errore con il messaggio
    /// previsto, in italiano e in inglese.
    #[test]
    fn validate_retry_timeout_zero_errore() {
        i18n::with_language("it", || {
            let err = validate_retry_timeout(0).expect_err("deve fallire");
            assert_eq!(
                err,
                "il timeout dei tentativi extra deve essere almeno 1 ms"
            );
        });
        i18n::with_language("en", || {
            let err = validate_retry_timeout(0).expect_err("deve fallire");
            assert_eq!(err, "retry timeout must be at least 1 ms");
        });
    }

    /// Porte di rilevamento valide: interpretate come --ports.
    #[test]
    fn parse_probe_ports_valide() {
        assert_eq!(parse_probe_ports("80,443").expect("valide"), vec![80, 443]);
        assert_eq!(
            parse_probe_ports("22,80,8000-8002").expect("valide"),
            vec![22, 80, 8000, 8001, 8002]
        );
    }

    /// Lista vuota: errore con messaggio nella lingua in uso (qui italiana).
    #[test]
    fn parse_probe_ports_vuota_errore() {
        i18n::with_language("it", || {
            let err = parse_probe_ports("").expect_err("deve fallire");
            assert!(
                err.to_string().contains("porte di rilevamento"),
                "messaggio: {err}"
            );
        });
    }

    /// Testo non numerico: errore con messaggio nella lingua in uso (qui
    /// italiana).
    #[test]
    fn parse_probe_ports_non_numerico_errore() {
        i18n::with_language("it", || {
            let err = parse_probe_ports("abc").expect_err("deve fallire");
            assert!(
                err.to_string().contains("porte di rilevamento"),
                "messaggio: {err}"
            );
        });
    }

    /// File ARP presente e leggibile: nessun errore.
    #[test]
    fn check_arp_file_file_valido_ok() {
        let file = temp_file_with("? (192.0.2.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n");
        assert!(check_arp_file(file.path()).is_ok());
    }

    /// File ARP inesistente: errore con messaggio nella lingua in uso (qui
    /// italiana).
    #[test]
    fn check_arp_file_inesistente_errore() {
        i18n::with_language("it", || {
            let err = check_arp_file(Path::new("/tmp/definitely-missing-netward-arp-file"))
                .expect_err("deve fallire");
            assert!(err.contains("non esiste"), "messaggio: {err}");
        });
    }

    /// Percorso che e una directory: errore con messaggio nella lingua in
    /// uso (qui italiana).
    #[test]
    fn check_arp_file_directory_errore() {
        i18n::with_language("it", || {
            let dir = tempfile::tempdir().expect("tempdir");
            let err = check_arp_file(dir.path()).expect_err("deve fallire");
            assert!(err.contains("non e un file"), "messaggio: {err}");
        });
    }

    /// Valid stdin content: returned unchanged.
    #[test]
    fn read_arp_stdin_valid_content_is_returned() {
        let input = "? (192.0.2.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n";
        let text = read_arp_stdin(input.as_bytes(), false).expect("valid input");
        assert_eq!(text, input);
    }

    /// stdin is a terminal: immediate error, without reading (the user
    /// would wait forever for input).
    #[test]
    fn read_arp_stdin_terminal_is_error() {
        i18n::with_language("it", || {
            let err = read_arp_stdin("".as_bytes(), true).expect_err("must fail");
            assert!(err.contains("terminale"), "message: {err}");
        });
    }

    /// Empty or whitespace-only content: error, in both languages.
    #[test]
    fn read_arp_stdin_empty_is_error() {
        i18n::with_language("it", || {
            let err = read_arp_stdin("".as_bytes(), false).expect_err("must fail");
            assert!(err.contains("vuota"), "message: {err}");
        });
        i18n::with_language("en", || {
            let err = read_arp_stdin("   \n".as_bytes(), false).expect_err("must fail");
            assert!(err.contains("empty"), "message: {err}");
        });
    }

    /// More than 1 MiB: error.
    #[test]
    fn read_arp_stdin_too_big_is_error() {
        i18n::with_language("en", || {
            let big = "x".repeat(MAX_ARP_STDIN_BYTES as usize + 1);
            let err = read_arp_stdin(big.as_bytes(), false).expect_err("must fail");
            assert!(err.contains("too large"), "message: {err}");
        });
    }

    /// Non-UTF-8 content: lossy conversion, no error.
    #[test]
    fn read_arp_stdin_non_utf8_is_lossy() {
        let bytes: &[u8] = b"? (192.0.2.1) at 2:0:0:0:0:1 on \xff en0\n";
        let text = read_arp_stdin(bytes, false).expect("lossy conversion");
        assert!(text.contains("192.0.2.1"), "text: {text}");
    }

    /// --arp-file inesistente: errore nella lingua in uso (qui italiana)
    /// prima della scansione. La scansione gira in un thread dedicato:
    /// `with_language` e sincrono e non puo avvolgere un `.await`.
    #[tokio::test]
    async fn arp_file_inesistente_errore_prima_della_scansione() {
        let mut args = args_for("127.0.0.1");
        args.arp_file = Some(Path::new("/tmp/definitely-missing-netward-arp-file").to_path_buf());
        let result = std::thread::spawn(move || {
            i18n::with_language("it", || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                runtime.block_on(run(args))
            })
        })
        .join()
        .expect("thread");
        let err = result.expect_err("deve fallire");
        assert!(err.to_string().contains("non esiste"), "messaggio: {err}");
    }
}
