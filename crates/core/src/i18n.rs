//! Localizzazione: registro delle lingue e traduzione delle chiavi.
//!
//! I file di traduzione sono TOML piatti in `crates/core/locales/`,
//! incorporati nel binario con `include_str!`. La lingua in uso e un
//! indice atomico nel registro `LOCALES`; i file vengono letti una sola
//! volta (`OnceLock`) e un file non valido produce una tabella vuota con
//! un `debug!`, mai un panic.
//!
//! Regole di base (vedi `docs/I18N.md`):
//! - chiave mancante nella lingua scelta: si usa l'inglese, poi la chiave
//!   stessa;
//! - i segnaposto hanno la forma `{nome}` e sono gli stessi in ogni lingua;
//! - nessuna funzione va mai in panic.

use crate::ports_spec::PortParseError;
use crate::{CoreError, TargetProblem};
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use tracing::debug;

/// Registro delle lingue disponibili: (codice, nome nella propria lingua,
/// contenuto del file TOML). Aggiungere una lingua significa aggiungere un
/// file `.toml` in `locales/` e una riga qui.
const LOCALES: &[(&str, &str, &str)] = &[
    ("en", "English", include_str!("../locales/en.toml")),
    ("it", "Italiano", include_str!("../locales/it.toml")),
];

/// Indice della lingua predefinita nel registro (inglese).
const DEFAULT_INDEX: usize = 0;

/// Lingua in uso: indice nel registro `LOCALES`.
static CURRENT: AtomicUsize = AtomicUsize::new(DEFAULT_INDEX);

// Sovrascrittura della lingua per il thread corrente, usata solo da
// `with_language` (test): ha la priorita sulla lingua globale `CURRENT`.
thread_local! {
    static OVERRIDE: Cell<Option<usize>> = const { Cell::new(None) };
}

/// Lingua attiva per il thread: la sovrascrittura di `with_language` se
/// presente, altrimenti la lingua globale `CURRENT`.
fn active_language() -> &'static str {
    let index = OVERRIDE
        .with(|override_| override_.get())
        .unwrap_or_else(|| CURRENT.load(Ordering::Relaxed));
    LOCALES[index].0
}

/// Marcatore neutro per i MAC localmente amministrati (privati/casuali):
/// valore scritto dal core e dai file esportati; si traduce solo quando
/// viene mostrato a video (vedi `localize_value`).
pub const VALUE_PRIVATE_MAC: &str = "(private/random MAC)";

/// Testo neutro di errore per file descriptor esauriti (valore del core).
pub const ERROR_FD_EXHAUSTED: &str = "too many open files";

/// Testo neutro di errore per risorse di sistema esaurite (valore del core).
pub const ERROR_RESOURCES_EXHAUSTED: &str = "system resources exhausted";

/// Imposta la lingua in uso. Il codice viene normalizzato (vedi
/// `normalize_code`); restituisce `false` se la lingua non e nel registro,
/// senza cambiare nulla.
pub fn set_language(code: &str) -> bool {
    match normalize_code(code).and_then(locale_index) {
        Some(index) => {
            CURRENT.store(index, Ordering::Relaxed);
            true
        }
        None => false,
    }
}

/// Esegue `f` con una lingua diversa, valida solo per il thread corrente.
/// Serve ai test per non toccare lo stato globale condiviso: il codice
/// viene normalizzato (codice sconosciuto: `f` viene eseguita senza
/// cambiare nulla), la sovrascrittura del thread viene ripristinata al
/// termine, anche se `f` va in panic. Il codice di produzione usa
/// `set_language`.
pub fn with_language<R>(code: &str, f: impl FnOnce() -> R) -> R {
    let Some(index) = normalize_code(code).and_then(locale_index) else {
        return f();
    };
    let previous = OVERRIDE.with(|override_| override_.replace(Some(index)));
    let _guard = RestoreOverride(previous);
    f()
}

/// Guardia che ripristina la sovrascrittura per thread al termine, anche
/// se la chiusura va in panic (solo per `with_language`).
struct RestoreOverride(Option<usize>);

impl Drop for RestoreOverride {
    fn drop(&mut self) {
        OVERRIDE.with(|override_| override_.set(self.0));
    }
}

/// Lingua in uso per il thread corrente: codice del registro (predefinito
/// "en"). Rispetta la sovrascrittura di `with_language`.
pub fn current_language() -> &'static str {
    active_language()
}

/// Elenco delle lingue del registro: (codice, nome nella propria lingua).
pub fn languages() -> Vec<(&'static str, &'static str)> {
    LOCALES
        .iter()
        .map(|(code, name, _)| (*code, *name))
        .collect()
}

/// Traduce una chiave nella lingua in uso. Chiave mancante: prima
/// l'inglese, poi la chiave stessa.
pub fn tr(key: &str) -> String {
    tr_in(active_language(), key)
}

/// Come `tr`, con la sostituzione dei segnaposto `{nome}`.
pub fn tr_args(key: &str, args: &[(&str, &str)]) -> String {
    tr_args_in(active_language(), key, args)
}

/// Descrive un [`CoreError`] nella lingua in uso (T7.3). Il `Display` del
/// core e in inglese (testo neutro per registri e libreria); qui il testo
/// si traduce a video con le chiavi `err_*` e i segnaposto del motivo
/// (vedi `docs/I18N.md`, sezione "Errori e messaggi del core").
pub fn describe_error(e: &CoreError) -> String {
    match e {
        CoreError::InvalidTarget { token, problem } => {
            let key = match problem {
                TargetProblem::NotIpv4 => "err_target_not_ipv4",
                TargetProblem::InvalidRange => "err_target_invalid_range",
                TargetProblem::InvalidCidr => "err_target_invalid_cidr",
                TargetProblem::EmptyRange => "err_target_empty_range",
            };
            tr_args(key, &[("token", token)])
        }
        CoreError::TooManyTargets(count) => {
            tr_args("err_too_many_targets", &[("count", &count.to_string())])
        }
        CoreError::Io(detail) => tr_args("err_io", &[("detail", &detail.to_string())]),
        CoreError::Serialize(detail) => tr_args("err_serialize", &[("detail", detail)]),
    }
}

/// Descrive un [`PortParseError`] nella lingua in uso (T7.3), con le
/// chiavi `err_ports_*`. Il segnaposto `{text}` di `err_ports_not_numeric`
/// riceve il testo non numerico senza virgolette.
pub fn describe_port_error(e: &PortParseError) -> String {
    match e {
        PortParseError::Empty => tr("err_ports_empty"),
        PortParseError::OutOfRange(port) => tr_args("err_ports_out_of_range", &[("port", port)]),
        PortParseError::ReversedRange(start, end) => tr_args(
            "err_ports_reversed",
            &[("start", &start.to_string()), ("end", &end.to_string())],
        ),
        PortParseError::NotNumeric(text) => tr_args("err_ports_not_numeric", &[("text", text)]),
    }
}

/// Se `value` e uno dei valori neutri noti (vedi le costanti del modulo)
/// lo traduce nella lingua in uso; altrimenti lo restituisce invariato.
/// Si usa solo per mostrare i valori a video: export e JSON scrivono il
/// valore neutro.
pub fn localize_value(value: &str) -> Cow<'_, str> {
    localize_value_in(active_language(), value)
}

/// Come `localize_value`, con la lingua indicata esplicitamente; usata
/// nei test per non toccare lo stato globale.
fn localize_value_in<'a>(lang: &str, value: &'a str) -> Cow<'a, str> {
    let key = if value == VALUE_PRIVATE_MAC {
        Some("value_private_mac")
    } else if value == ERROR_FD_EXHAUSTED {
        Some("error_fd_exhausted")
    } else if value == ERROR_RESOURCES_EXHAUSTED {
        Some("error_resources_exhausted")
    } else {
        None
    };
    match key {
        Some(key) => Cow::Owned(tr_in(lang, key)),
        None => Cow::Borrowed(value),
    }
}

/// Traduce una chiave in una lingua data, senza toccare lo stato globale.
/// Chiave mancante nella lingua scelta: si usa l'inglese; se manca anche
/// li, resta la chiave stessa. Una lingua sconosciuta usa l'inglese.
pub fn tr_in(lang: &str, key: &str) -> String {
    translate(lang, key).unwrap_or_else(|| key.to_string())
}

/// Come `tr_in`, con la sostituzione dei segnaposto `{nome}`; i
/// segnaposto sconosciuti restano come sono.
pub fn tr_args_in(lang: &str, key: &str, args: &[(&str, &str)]) -> String {
    let text = translate(lang, key).unwrap_or_else(|| key.to_string());
    fill_placeholders(&text, args)
}

/// Normalizza un codice lingua: toglie la codifica (`.UTF-8`) e i
/// modificatori (`@...`), sostituisce `_` con `-` e confronta senza
/// distinzione di maiuscole. Prima cerca il codice esatto del registro
/// (per esempio "pt-br"), poi la lingua di base ("it-IT" -> "it").
/// "C", "POSIX" e il codice vuoto restituiscono `None`.
pub fn normalize_code(raw: &str) -> Option<&'static str> {
    let cleaned = clean_code(raw);
    if cleaned.is_empty()
        || cleaned.eq_ignore_ascii_case("C")
        || cleaned.eq_ignore_ascii_case("POSIX")
    {
        return None;
    }
    if let Some((code, _, _)) = LOCALES
        .iter()
        .find(|(c, _, _)| c.eq_ignore_ascii_case(&cleaned))
    {
        return Some(code);
    }
    let base = cleaned.split('-').next().unwrap_or("");
    LOCALES
        .iter()
        .find(|(c, _, _)| c.eq_ignore_ascii_case(base))
        .map(|(code, _, _)| *code)
}

/// Sceglie la lingua in base alle fonti disponibili, in ordine di
/// priorita: riga di comando, variabile d'ambiente, configurazione
/// (ignorando "auto"), sistema; se nessuna vale, l'inglese. I valori che
/// non si normalizzano vengono saltati.
pub fn pick_language(
    cli: Option<&str>,
    env: Option<&str>,
    config: Option<&str>,
    system: Option<&str>,
) -> &'static str {
    for raw in [cli, env, config, system].into_iter().flatten() {
        let value = raw.trim();
        if value.eq_ignore_ascii_case("auto") {
            continue;
        }
        if let Some(code) = normalize_code(value) {
            return code;
        }
    }
    LOCALES[DEFAULT_INDEX].0
}

/// Determina la lingua: legge la variabile d'ambiente `NETWARD_LANG` e la
/// lingua del sistema (`sys_locale::get_locale`) e delega a
/// `pick_language`.
pub fn detect_language(cli: Option<&str>, config: Option<&str>) -> &'static str {
    let env = std::env::var("NETWARD_LANG").ok();
    let system = sys_locale::get_locale();
    pick_language(cli, env.as_deref(), config, system.as_deref())
}

/// Tabella di traduzione per ogni lingua del registro, caricata una volta
/// sola. Un file non valido produce una tabella vuota (con un `debug!`),
/// mai un panic.
fn tables() -> &'static [HashMap<String, String>] {
    static TABLES: OnceLock<Vec<HashMap<String, String>>> = OnceLock::new();
    TABLES.get_or_init(|| {
        LOCALES
            .iter()
            .map(
                |(_, _, text)| match toml::from_str::<HashMap<String, String>>(text) {
                    Ok(map) => map,
                    Err(error) => {
                        debug!("file di traduzione non valido: {error}");
                        HashMap::new()
                    }
                },
            )
            .collect()
    })
}

/// Indice nel registro di un codice lingua gia normalizzato.
fn locale_index(code: &str) -> Option<usize> {
    LOCALES
        .iter()
        .position(|(c, _, _)| c.eq_ignore_ascii_case(code))
}

/// Traduzione di una chiave: nella lingua richiesta (o l'inglese se la
/// lingua non e nel registro), con ripiego sull'inglese.
fn translate(lang: &str, key: &str) -> Option<String> {
    let index = locale_index(lang).unwrap_or(DEFAULT_INDEX);
    if let Some(text) = tables()[index].get(key) {
        return Some(text.clone());
    }
    if index != DEFAULT_INDEX {
        if let Some(text) = tables()[DEFAULT_INDEX].get(key) {
            return Some(text.clone());
        }
    }
    debug!("chiave di traduzione mancante: {key}");
    None
}

/// Pulisce un codice lingua: via modificatori (`@...`) e codifica
/// (`.UTF-8`), `_` diventa `-`.
fn clean_code(raw: &str) -> String {
    let without_modifier = raw.split('@').next().unwrap_or("");
    let without_encoding = without_modifier.split('.').next().unwrap_or("");
    without_encoding.replace('_', "-").trim().to_string()
}

/// Sostituisce i segnaposto `{nome}`; quelli non presenti in `args`
/// restano come sono.
fn fill_placeholders(text: &str, args: &[(&str, &str)]) -> String {
    let mut result = text.to_string();
    for (name, value) in args {
        result = result.replace(&format!("{{{name}}}"), value);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tabella di traduzione di una lingua del registro (solo test).
    fn table(code: &str) -> &'static HashMap<String, String> {
        let index = LOCALES
            .iter()
            .position(|(c, _, _)| *c == code)
            .expect("codice presente nel registro");
        &tables()[index]
    }

    /// Estrae i segnaposto `{nome}` da un testo, nell'ordine in cui
    /// appaiono (solo test).
    fn placeholders(text: &str) -> Vec<String> {
        let mut result = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find('{') {
            let Some(end) = rest[start..].find('}') else {
                break;
            };
            result.push(rest[start..start + end + 1].to_string());
            rest = &rest[start + end + 1..];
        }
        result
    }

    #[test]
    fn ogni_lingua_ha_le_stesse_chiavi_dell_inglese() {
        let en = table("en");
        for (code, _, _) in LOCALES {
            let other = table(code);
            let mut expected: Vec<&String> = en.keys().collect();
            let mut got: Vec<&String> = other.keys().collect();
            expected.sort();
            got.sort();
            assert_eq!(expected, got, "chiavi diverse per la lingua {code}");
        }
    }

    #[test]
    fn i_segnaposto_di_ogni_chiave_sono_uguali_all_inglese() {
        let en = table("en");
        for (code, _, _) in LOCALES {
            let other = table(code);
            for (key, text) in en {
                let expected = placeholders(text);
                let got = placeholders(other.get(key).map(String::as_str).unwrap_or(""));
                assert_eq!(expected, got, "segnaposto diversi per {key} in {code}");
            }
        }
    }

    #[test]
    fn nessun_valore_vuoto_e_codici_in_minuscolo() {
        for (code, _, _) in LOCALES {
            assert_eq!(
                *code,
                code.to_lowercase(),
                "codice non in minuscolo: {code}"
            );
            for (key, text) in table(code) {
                assert!(!text.trim().is_empty(), "valore vuoto per {key} in {code}");
            }
        }
    }

    #[test]
    fn languages_elenco_delle_lingue() {
        let langs = languages();
        assert!(langs.contains(&("en", "English")));
        assert!(langs.contains(&("it", "Italiano")));
        assert_eq!(langs.len(), LOCALES.len());
    }

    #[test]
    fn tr_in_traduce_nelle_due_lingue() {
        assert_eq!(tr_in("en", "cli_error_prefix"), "error");
        assert_eq!(tr_in("it", "cli_error_prefix"), "errore");
    }

    #[test]
    fn tr_args_in_sostituisce_i_segnaposto() {
        assert_eq!(
            tr_args_in(
                "it",
                "cli_summary_alive",
                &[("alive", "5"), ("total", "10"), ("seconds", "2")]
            ),
            "5 host vivi su 10 scansionati in 2s"
        );
        // segnaposto sconosciuti restano come sono
        assert_eq!(
            tr_args_in("en", "cli_summary_alive", &[("altro", "x")]),
            "Alive hosts: {alive} of {total} scanned in {seconds}s"
        );
    }

    /// `describe_error` traduce ogni variante di `CoreError` nella lingua
    /// in uso (T7.3): inglese di default e italiano con `with_language`.
    #[test]
    fn describe_error_traduce_ogni_variante_in_en_e_it() {
        let casi: Vec<(CoreError, &str, &str)> = vec![
            (
                CoreError::InvalidTarget {
                    token: "999.1.1.1".to_string(),
                    problem: TargetProblem::NotIpv4,
                },
                "999.1.1.1: not a valid IPv4 address (only IPv4 is supported)",
                "999.1.1.1: non e un indirizzo IPv4 valido (e supportato solo IPv4)",
            ),
            (
                CoreError::InvalidTarget {
                    token: "10.0.0.1-10.0.0.50".to_string(),
                    problem: TargetProblem::InvalidRange,
                },
                "10.0.0.1-10.0.0.50: invalid range",
                "10.0.0.1-10.0.0.50: intervallo non valido",
            ),
            (
                CoreError::InvalidTarget {
                    token: "10.0.0.0/33".to_string(),
                    problem: TargetProblem::InvalidCidr,
                },
                "10.0.0.0/33: invalid CIDR",
                "10.0.0.0/33: CIDR non valido",
            ),
            (
                CoreError::InvalidTarget {
                    token: "10.0.0.0/31".to_string(),
                    problem: TargetProblem::EmptyRange,
                },
                "10.0.0.0/31: empty range",
                "10.0.0.0/31: intervallo vuoto",
            ),
            (
                CoreError::TooManyTargets(5),
                "too many addresses: 5",
                "troppi indirizzi: 5",
            ),
            (
                CoreError::Io(std::io::Error::other("boom")),
                "I/O error: boom",
                "errore di I/O: boom",
            ),
            (
                CoreError::Serialize("boom".to_string()),
                "serialization error: boom",
                "errore di serializzazione: boom",
            ),
        ];
        for (err, en, it) in casi {
            assert_eq!(with_language("en", || describe_error(&err)), en);
            assert_eq!(with_language("it", || describe_error(&err)), it);
        }
    }

    /// `describe_port_error` traduce ogni variante di `PortParseError`
    /// nella lingua in uso (T7.3).
    #[test]
    fn describe_port_error_traduce_ogni_variante_in_en_e_it() {
        let casi: Vec<(PortParseError, &str, &str)> = vec![
            (
                PortParseError::Empty,
                "port string is empty",
                "stringa porte vuota",
            ),
            (
                PortParseError::OutOfRange("0".to_string()),
                "invalid port 0: must be between 1 and 65535",
                "porta 0 non valida: deve essere tra 1 e 65535",
            ),
            (
                PortParseError::ReversedRange(100, 50),
                "reversed range: 100-50",
                "intervallo invertito: 100-50",
            ),
            (
                PortParseError::NotNumeric("abc".to_string()),
                "not a number: abc",
                "testo non numerico: abc",
            ),
        ];
        for (err, en, it) in casi {
            assert_eq!(with_language("en", || describe_port_error(&err)), en);
            assert_eq!(with_language("it", || describe_port_error(&err)), it);
        }
    }

    #[test]
    fn localize_value_in_traduce_i_valori_neutri_noti() {
        assert_eq!(
            localize_value_in("en", VALUE_PRIVATE_MAC),
            "(private/random MAC)"
        );
        assert_eq!(
            localize_value_in("it", VALUE_PRIVATE_MAC),
            "(MAC privato/casuale)"
        );
        assert_eq!(
            localize_value_in("en", ERROR_FD_EXHAUSTED),
            "too many open files"
        );
        assert_eq!(
            localize_value_in("it", ERROR_FD_EXHAUSTED),
            "troppi file aperti"
        );
        assert_eq!(
            localize_value_in("en", ERROR_RESOURCES_EXHAUSTED),
            "system resources exhausted"
        );
        assert_eq!(
            localize_value_in("it", ERROR_RESOURCES_EXHAUSTED),
            "risorse di sistema esaurite"
        );
    }

    #[test]
    fn localize_value_in_valore_sconosciuto_resta_invariato() {
        // Valore non noto: restituito invariato e "in prestito" (nessuna
        // allocazione).
        let sconosciuto = "Apple, Inc.";
        assert_eq!(localize_value_in("it", sconosciuto), sconosciuto);
        assert!(matches!(
            localize_value_in("it", sconosciuto),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn chiave_mancante_ripiego_sull_inglese_poi_la_chiave() {
        // lingua sconosciuta: ripiego sull'inglese
        assert_eq!(tr_in("xx", "cli_error_prefix"), "error");
        // chiave presente in nessuna lingua: resta la chiave stessa
        assert_eq!(
            tr_in("it", "chiave_inesistente_di_prova"),
            "chiave_inesistente_di_prova"
        );
        assert_eq!(
            tr_in("xx", "chiave_inesistente_di_prova"),
            "chiave_inesistente_di_prova"
        );
    }

    #[test]
    fn normalize_code_normalizza_i_codici() {
        assert_eq!(normalize_code("it_IT.UTF-8"), Some("it"));
        assert_eq!(normalize_code("it-IT"), Some("it"));
        assert_eq!(normalize_code("IT"), Some("it"));
        assert_eq!(normalize_code("en_US@euro"), Some("en"));
        assert_eq!(normalize_code("C"), None);
        assert_eq!(normalize_code("POSIX"), None);
        assert_eq!(normalize_code(""), None);
        assert_eq!(normalize_code("xx"), None);
    }

    #[test]
    fn pick_language_segue_l_ordine_di_priorita() {
        assert_eq!(
            pick_language(Some("it"), Some("en"), Some("en"), Some("en")),
            "it"
        );
        assert_eq!(
            pick_language(None, Some("it"), Some("en"), Some("en")),
            "it"
        );
        assert_eq!(pick_language(None, None, Some("it"), Some("en")), "it");
        assert_eq!(pick_language(None, None, None, Some("it")), "it");
        assert_eq!(pick_language(None, None, None, None), "en");
    }

    #[test]
    fn pick_language_ignora_auto_e_valori_non_validi() {
        // "auto" viene ignorato (soprattutto nella configurazione)
        assert_eq!(pick_language(None, None, Some("auto"), Some("it")), "it");
        assert_eq!(pick_language(Some("auto"), None, None, None), "en");
        // valori che non si normalizzano vengono saltati
        assert_eq!(pick_language(Some("xx"), Some("it"), None, None), "it");
        assert_eq!(
            pick_language(Some("C"), Some("POSIX"), Some(""), Some("xx")),
            "en"
        );
    }

    // Unico test che tocca lo stato globale: usa solo un codice sconosciuto
    // (ritorna false, nessun cambio) e "en" (ritorna true, nessun cambio
    // effettivo perche e gia la lingua predefinita). Mai "it" sullo stato
    // globale: per la lingua italiana nei test si usa `with_language`.
    #[test]
    fn set_language_rifiuta_codici_sconosciuti_e_accetta_en() {
        assert_eq!(current_language(), "en", "lingua predefinita");
        // codice sconosciuto: false e nessuna modifica
        assert!(!set_language("xx"));
        assert_eq!(current_language(), "en");
        // "en": true, nessun cambio effettivo (e gia la lingua predefinita)
        assert!(set_language("en"));
        assert_eq!(current_language(), "en");
    }

    #[test]
    fn with_language_cambia_la_lingua_solo_dentro_la_chiusura() {
        let before = current_language();
        with_language("it", || {
            assert_eq!(current_language(), "it");
            assert_eq!(tr("cli_error_prefix"), "errore");
            assert_eq!(
                tr_args(
                    "cli_summary_alive",
                    &[("alive", "3"), ("total", "10"), ("seconds", "2")]
                ),
                "3 host vivi su 10 scansionati in 2s"
            );
            // localize_value usa la lingua attiva del thread
            assert_eq!(localize_value(ERROR_FD_EXHAUSTED), "troppi file aperti");
        });
        assert_eq!(current_language(), before);
    }

    #[test]
    fn with_language_ripristina_anche_in_caso_di_panic() {
        let before = current_language();
        let result = std::panic::catch_unwind(|| with_language("it", || panic!("boom")));
        assert!(result.is_err());
        assert_eq!(current_language(), before);
    }

    #[test]
    fn with_language_due_thread_contemporanei_vedono_ciascuno_la_propria() {
        // I due thread entrano in `with_language` con lingue diverse e si
        // sincronizzano con una barriera: ciascuno vede la propria lingua,
        // senza interferenze (la sovrascrittura e per thread).
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let italiano = {
            let barrier = std::sync::Arc::clone(&barrier);
            std::thread::spawn(move || {
                with_language("it", || {
                    barrier.wait();
                    assert_eq!(current_language(), "it");
                    assert_eq!(tr("cli_error_prefix"), "errore");
                })
            })
        };
        let inglese = {
            let barrier = std::sync::Arc::clone(&barrier);
            std::thread::spawn(move || {
                with_language("en", || {
                    barrier.wait();
                    assert_eq!(current_language(), "en");
                    assert_eq!(tr("cli_error_prefix"), "error");
                })
            })
        };
        italiano.join().expect("thread in italiano");
        inglese.join().expect("thread in inglese");
    }

    #[test]
    fn with_language_annidamento_ripristina_il_valore_precedente() {
        let before = current_language();
        with_language("en", || {
            assert_eq!(current_language(), "en");
            with_language("it", || {
                assert_eq!(current_language(), "it");
            });
            // tornato all'esterno: di nuovo "en"
            assert_eq!(current_language(), "en");
        });
        assert_eq!(current_language(), before);
    }

    #[test]
    fn with_language_codice_sconosciuto_non_cambia_nulla() {
        let before = current_language();
        with_language("xx", || {
            assert_eq!(current_language(), before);
        });
        assert_eq!(current_language(), before);
    }
}
