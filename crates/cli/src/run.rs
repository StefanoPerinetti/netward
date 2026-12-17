use crate::args::Args;
use anyhow::bail;
use rustscan_core::target::parse_targets;
use std::net::IpAddr;

/// Esegue la scansione e ritorna il codice di uscita.
pub async fn run(_args: Args) -> anyhow::Result<i32> {
    todo!()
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
}
