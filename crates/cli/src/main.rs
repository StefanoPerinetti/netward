mod args;
mod output;
mod ports_arg;
mod run;

use clap::{CommandFactory, FromArgMatches};
use netward_core::i18n;

/// Cerca a mano `--lang X` o `--lang=X` in argv (T7.4): la lingua va
/// determinata prima di leggere gli altri argomenti, cosi errori e aiuto
/// sono gia nella lingua scelta. Se ci sono piu occorrenze vale l'ultima.
/// Restituisce il valore grezzo dell'ultima occorrenza (`None` se non c'e
/// nessuna occorrenza o manca il valore). Usa `args_os` con conversione
/// lossy: un argomento non UTF-8 non deve far andare in panic la ricerca.
fn scan_lang_arg() -> Option<String> {
    let mut found = None;
    let mut argv = std::env::args_os().skip(1);
    while let Some(arg) = argv.next() {
        let arg = arg.to_string_lossy();
        if arg == "--lang" {
            found = argv
                .next()
                .map(|value| value.to_string_lossy().into_owned());
        } else if let Some(value) = arg.strip_prefix("--lang=") {
            found = Some(value.to_string());
        }
    }
    found
}

/// Stampa su stderr il messaggio per una lingua sconosciuta (con le lingue
/// disponibili nel messaggio) ed esce con codice 2 (argomenti non validi).
fn exit_unknown_lang(raw: &str) -> ! {
    let available = i18n::languages()
        .iter()
        .map(|(code, _)| *code)
        .collect::<Vec<_>>()
        .join(", ");
    eprintln!(
        "{}",
        i18n::tr_args(
            "cli_err_unknown_lang",
            &[("code", raw), ("available", &available)]
        )
    );
    std::process::exit(2)
}

/// Parsing degli argomenti con aiuto composto a runtime nella lingua in uso
/// (T7.4): `Args::command()` (clap::CommandFactory), poi `mut_arg` per ogni
/// argomento con `tr("cli_help_<id>")` e `.about(tr("cli_about"))`; i
/// commenti `///` in italiano del codice restano il ripiego. Limite noto:
/// gli errori interni di clap (opzione sconosciuta, valore mancante, ecc.)
/// restano in inglese, perche clap non espone un punto di traduzione per
/// quei testi.
fn parse_args() -> args::Args {
    let mut command = args::Args::command().about(i18n::tr("cli_about"));
    let ids: Vec<String> = command
        .get_arguments()
        .map(|arg| arg.get_id().as_str().to_string())
        .collect();
    for id in ids {
        command = command.mut_arg(&id, |arg| arg.help(i18n::tr(&format!("cli_help_{id}"))));
    }
    let matches = match command.try_get_matches() {
        Ok(matches) => matches,
        Err(error) => error.exit(),
    };
    match args::Args::from_arg_matches(&matches) {
        Ok(args) => args,
        Err(error) => error.exit(),
    }
}

#[tokio::main]
async fn main() {
    // La lingua si determina prima di leggere gli altri argomenti (T7.4):
    // `--lang` viene cercato a mano in argv, cosi anche i messaggi di errore
    // e l'aiuto sono nella lingua scelta.
    let cli_lang = scan_lang_arg();
    if let Some(raw) = &cli_lang {
        if i18n::normalize_code(raw).is_none() {
            exit_unknown_lang(raw);
        }
    }
    // detect_language legge anche NETWARD_LANG e la lingua del sistema.
    let lang = i18n::detect_language(cli_lang.as_deref(), None);
    i18n::set_language(lang);

    // Alza il limite di file descriptor prima di qualsiasi altra operazione:
    // un fallimento non e fatale, la scansione ridurra la concorrenza.
    let _ = netward_core::limits::raise_fd_limit();
    let args = parse_args();
    match run::run(args).await {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("{}: {e:#}", i18n::tr("cli_error_prefix"));
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Contenuto di en.toml, incorporato per il test delle chiavi.
    const EN_TOML: &str = include_str!("../../core/locales/en.toml");

    /// True se en.toml contiene una riga `nome = ...` (solo test).
    fn chiave_in_en(nome: &str) -> bool {
        EN_TOML
            .lines()
            .any(|line| line.starts_with(&format!("{nome} =")))
    }

    /// Ogni argomento di Args ha la sua chiave `cli_help_<id>` in en.toml
    /// (T7.4): si itera su `Args::command().get_arguments()`. Il test vive
    /// qui (e non in tests/cli.rs) perche i test d'integrazione non possono
    /// importare i moduli del binario.
    #[test]
    fn ogni_argomento_ha_la_chiave_cli_help() {
        let mut contati = 0;
        for arg in args::Args::command().get_arguments() {
            let key = format!("cli_help_{}", arg.get_id().as_str());
            assert!(chiave_in_en(&key), "chiave mancante in en.toml: {key}");
            contati += 1;
        }
        assert!(contati > 0, "nessun argomento trovato in Args::command()");
    }

    /// La chiave `cli_about` esiste in en.toml.
    #[test]
    fn la_chiave_cli_about_esiste() {
        assert!(chiave_in_en("cli_about"));
    }
}
