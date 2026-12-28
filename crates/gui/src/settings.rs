//! Preferenze dell'applicazione: caricamento e salvataggio su file TOML.
//!
//! Logica pura, testabile senza egui. Il file viene scritto in modo atomico
//! (file temporaneo nella stessa cartella, poi rinomina) per evitare
//! corruzioni in caso di crash. Un file mancante o illeggibile non blocca
//! l'avvio: si usano i valori predefiniti e si restituisce un messaggio.

use crate::state::{ports_to_text, Column, Preferences, ALL_COLUMNS};
use netward_core::config::ScanConfig;
use netward_core::i18n;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Impostazioni persistite su file TOML (preferenze e ultimi valori usati).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub timeout_ms: u64,
    pub threads: usize,
    pub ports: String,
    pub start_ip: String,
    pub end_ip: String,
    pub only_alive: bool,
    /// Nomi delle colonne visibili (es. "Ip", "Stato", ...).
    pub visible_columns: Vec<String>,
    /// Rilevamento degli host (T6.7c): sonde TCP, porte di rilevamento,
    /// tentativi extra e tabella ARP. La struct ha `#[serde(default)]`:
    /// i file vecchi senza questi campi prendono i predefiniti.
    pub tcp_probe: bool,
    pub probe_ports: String,
    pub retries: u32,
    pub retry_timeout_ms: u64,
    pub arp_detect: bool,
    /// Lingua scelta dall'utente (T7.5): "auto" (lingua del sistema) oppure
    /// un codice lingua (es. "it", "en"). I file vecchi senza questo campo
    /// prendono "auto". Un valore sconosciuto viene conservato: la
    /// validazione avviene al momento dell'uso (`i18n::detect_language`).
    #[serde(default = "default_language")]
    pub language: String,
}

/// Valore predefinito del campo `language`: "auto" (lingua del sistema).
fn default_language() -> String {
    "auto".to_string()
}

impl Default for Settings {
    /// Valori iniziali dell'app: timeout 1000 ms, 200 thread, porte
    /// 22/80/443, range 192.168.1.1-254, solo host vivi e tutte le colonne
    /// tranne Banner (nascosta di default finche l'utente non la attiva dal
    /// menu "Colonne"). I campi di rilevamento (T6.7c) vengono da
    /// `ScanConfig::default()`.
    fn default() -> Self {
        let d = ScanConfig::default();
        Self {
            timeout_ms: 1000,
            threads: 200,
            ports: "22,80,443".to_string(),
            start_ip: "192.168.1.1".to_string(),
            end_ip: "192.168.1.254".to_string(),
            only_alive: true,
            visible_columns: ALL_COLUMNS
                .iter()
                .filter(|c| **c != Column::Banner)
                .map(|c| c.name().to_string())
                .collect(),
            tcp_probe: d.tcp_probe,
            probe_ports: ports_to_text(&d.probe_ports),
            retries: d.retries,
            retry_timeout_ms: d.retry_timeout_ms,
            arp_detect: d.arp_detect,
            language: default_language(),
        }
    }
}

/// Percorso del file di configurazione.
///
/// - macOS: `<home>/Library/Application Support/Netward/config.toml`
/// - altri sistemi: `<xdg>/netward/config.toml` oppure
///   `<home>/.config/netward/config.toml`
///
/// Restituisce `None` se manca la home (e, sui sistemi non macOS, manca
/// anche la variabile XDG).
pub fn config_path(home: Option<&str>, xdg: Option<&str>, macos: bool) -> Option<PathBuf> {
    if macos {
        let home = home?;
        Some(PathBuf::from(home).join("Library/Application Support/Netward/config.toml"))
    } else if let Some(xdg) = xdg {
        Some(PathBuf::from(xdg).join("netward/config.toml"))
    } else {
        let home = home?;
        Some(PathBuf::from(home).join(".config/netward/config.toml"))
    }
}

/// Errore strutturato del caricamento delle impostazioni (T7.8): il testo
/// del messaggio viene costruito dopo, nella lingua in uso, con
/// `format_load_error`. Il file mancante non e un errore (si usano i
/// valori predefiniti senza messaggio).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// File presente ma illeggibile (permessi, non e un file, ...).
    Unreadable,
    /// TOML non valido; `line` e il numero di riga dell'errore, se la
    /// libreria lo riporta.
    InvalidToml { line: Option<usize> },
}

/// Carica le impostazioni dal file `path` senza formattare messaggi:
/// restituisce `(Settings, Option<LoadError>)`. E la base di `load_from` e
/// di `App::new` (T7.8), che costruiscono il testo del messaggio solo dopo
/// aver impostato la lingua. Non va mai in panic.
pub fn load_structured(path: &Path) -> (Settings, Option<LoadError>) {
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (Settings::default(), None);
        }
        Err(_) => return (Settings::default(), Some(LoadError::Unreadable)),
    };
    match toml::from_str::<Settings>(&content) {
        Ok(s) => (s, None),
        Err(e) => {
            // Numero di riga dall'errore della libreria: conteggio dei '\n'
            // prima dell'inizio dello span. Lo span e in byte: si lavora sui
            // byte grezzi per non panicare se l'offset non e su un confine
            // di carattere UTF-8. Se lo span manca, si omette.
            let riga = e.span().map(|range| {
                let bytes = content.as_bytes();
                let end = range.start.min(bytes.len());
                bytes[..end].iter().filter(|&&b| b == b'\n').count() + 1
            });
            (
                Settings::default(),
                Some(LoadError::InvalidToml { line: riga }),
            )
        }
    }
}

/// Costruisce il messaggio di errore del caricamento nella lingua in uso
/// (T7.8). Il messaggio non contiene mai l'estratto del file ne l'errore
/// grezzo della libreria.
pub(crate) fn format_load_error(err: &LoadError, path: &Path) -> String {
    let path_str = path.display().to_string();
    match err {
        LoadError::Unreadable => i18n::tr_args("gui_settings_unreadable", &[("path", &path_str)]),
        LoadError::InvalidToml { line: Some(n) } => i18n::tr_args(
            "gui_settings_invalid_line",
            &[("path", &path_str), ("line", &n.to_string())],
        ),
        LoadError::InvalidToml { line: None } => {
            i18n::tr_args("gui_settings_invalid", &[("path", &path_str)])
        }
    }
}

/// Carica le impostazioni dal file `path` con il messaggio gia formattato
/// nella lingua in uso. Comodita usata solo dai test (T7.8): il codice di
/// produzione usa `load_structured` + `format_load_error`, per costruire il
/// messaggio di avvio solo dopo aver impostato la lingua.
///
/// File mancante -> `(default, None)`. TOML non valido o file illeggibile ->
/// `(default, Some(messaggio tradotto nella lingua in uso, T7.7, su una
/// sola riga))`. Il messaggio non contiene mai l'estratto del file ne
/// l'errore grezzo della libreria. Non va mai in panic.
#[cfg(test)]
pub fn load_from(path: &Path) -> (Settings, Option<String>) {
    let (s, err) = load_structured(path);
    (s, err.map(|e| format_load_error(&e, path)))
}

/// Contatore usato per rendere unico il nome del file temporaneo.
static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Salva le impostazioni su `path` in modo atomico: crea le cartelle, scrive
/// su un file temporaneo nella stessa directory e poi rinomina. Restituisce
/// `Err(testo breve)` se qualcosa fallisce; non va mai in panic.
pub fn save_to(path: &Path, s: &Settings) -> Result<(), String> {
    // I messaggi sono tradotti nella lingua in uso (T7.7); il dettaglio
    // tecnico dell'errore resta com'e nel segnaposto `{detail}`.
    let dir = path
        .parent()
        .ok_or_else(|| i18n::tr("gui_settings_no_dir"))?;
    std::fs::create_dir_all(dir)
        .map_err(|e| i18n::tr_args("gui_settings_mkdir_failed", &[("detail", &e.to_string())]))?;
    let n = TMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let tmp_path = dir.join(format!(".{}.{}.tmp", std::process::id(), n));
    let toml_str = toml::to_string(s).map_err(|e| {
        i18n::tr_args(
            "gui_settings_serialize_failed",
            &[("detail", &e.to_string())],
        )
    })?;
    std::fs::write(&tmp_path, toml_str).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        i18n::tr_args(
            "gui_settings_tmp_write_failed",
            &[("detail", &e.to_string())],
        )
    })?;
    std::fs::rename(&tmp_path, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        i18n::tr_args("gui_settings_rename_failed", &[("detail", &e.to_string())])
    })?;
    Ok(())
}

/// Costruisce il messaggio di "preferenze non valide" nella lingua in uso
/// (T7.8): il dettaglio e l'errore di `to_config`, gia tradotto. `invalid`
/// viene passato solo quando la validazione e fallita, quindi il ramo `Ok`
/// e inarrivabile (ma il codice non puo andare in panic).
pub(crate) fn format_prefs_error(invalid: &Preferences) -> String {
    match invalid.to_config() {
        Err(e) => i18n::tr_args("gui_settings_prefs_invalid", &[("detail", &e)]),
        Ok(_) => String::new(),
    }
}

impl Settings {
    /// Converte in `Preferences` senza formattare messaggi (T7.8):
    /// restituisce `(Preferences, Option<Preferences>)`. Il secondo
    /// elemento e il valore originale non valido quando la validazione
    /// fallisce (in quel caso il primo e il default); il testo viene
    /// costruito dopo con `format_prefs_error`, nella lingua in uso.
    pub fn preferences_structured(&self) -> (Preferences, Option<Preferences>) {
        let p = Preferences {
            timeout_ms: self.timeout_ms,
            threads: self.threads,
            ports_text: self.ports.clone(),
            tcp_probe: self.tcp_probe,
            probe_ports_text: self.probe_ports.clone(),
            retries: self.retries,
            retry_timeout_ms: self.retry_timeout_ms,
            arp_detect: self.arp_detect,
        };
        match p.to_config() {
            Ok(_) => (p, None),
            Err(_) => (Preferences::default(), Some(p)),
        }
    }

    /// Converte in `Preferences` con il messaggio gia formattato nella
    /// lingua in uso. Comodita usata solo dai test (T7.8): la produzione
    /// usa `preferences_structured` + `format_prefs_error`. Se i valori non
    /// sono validi (es. thread 0) ritorna i `Preferences` predefiniti e un
    /// messaggio di errore.
    #[cfg(test)]
    pub fn preferences(&self) -> (Preferences, Option<String>) {
        let (p, invalid) = self.preferences_structured();
        (p, invalid.as_ref().map(format_prefs_error))
    }

    /// Converte i nomi in `Column`, ignorando quelli sconosciuti (ad esempio
    /// i nomi di una versione precedente dell'app) e riportando l'ordine
    /// canonico (`ALL_COLUMNS`). Garantisce almeno una colonna: un
    /// config.toml salvato prima dell'aggiunta di MAC, Vendor e Banner
    /// continua a funzionare e le nuove colonne restano nascoste.
    pub fn columns(&self) -> Vec<Column> {
        let mut cols: Vec<Column> = self
            .visible_columns
            .iter()
            .filter_map(|name| Column::from_name(name))
            .collect();
        cols.sort_by_key(|c| {
            ALL_COLUMNS
                .iter()
                .position(|&a| a == *c)
                .unwrap_or(usize::MAX)
        });
        cols.dedup();
        if cols.is_empty() {
            vec![Column::Ip]
        } else {
            cols
        }
    }

    /// Costruisce `Settings` dai valori correnti dell'applicazione. Il campo
    /// `language` non fa parte dei valori passati: riceve il predefinito
    /// "auto" perche la lingua e gestita da `App` (vedi `save_settings`,
    /// che lo sovrascrive con la scelta dell'utente prima di salvare).
    pub fn from_app(
        prefs: &Preferences,
        start_ip: &str,
        end_ip: &str,
        only_alive: bool,
        columns: &[Column],
    ) -> Settings {
        Settings {
            timeout_ms: prefs.timeout_ms,
            threads: prefs.threads,
            ports: prefs.ports_text.clone(),
            start_ip: start_ip.to_string(),
            end_ip: end_ip.to_string(),
            only_alive,
            visible_columns: columns.iter().map(|c| c.name().to_string()).collect(),
            tcp_probe: prefs.tcp_probe,
            probe_ports: prefs.probe_ports_text.clone(),
            retries: prefs.retries,
            retry_timeout_ms: prefs.retry_timeout_ms,
            arp_detect: prefs.arp_detect,
            language: default_language(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rimuove ricorsivamente una directory di test ignorando gli errori.
    fn cleanup(dir: &Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn config_path_macos_con_home() {
        let p = config_path(Some("/Users/test"), None, true);
        assert_eq!(
            p,
            Some(PathBuf::from(
                "/Users/test/Library/Application Support/Netward/config.toml"
            ))
        );
    }

    #[test]
    fn config_path_con_xdg_ha_la_priorita_sulla_home() {
        let p = config_path(Some("/home/test"), Some("/xdg"), false);
        assert_eq!(p, Some(PathBuf::from("/xdg/netward/config.toml")));
    }

    #[test]
    fn config_path_senza_xdg_usa_la_home() {
        let p = config_path(Some("/home/test"), None, false);
        assert_eq!(
            p,
            Some(PathBuf::from("/home/test/.config/netward/config.toml"))
        );
    }

    #[test]
    fn config_path_senza_home_e_xdg_restituisce_none() {
        assert_eq!(config_path(None, None, false), None);
        // Su macOS la home e obbligatoria anche senza xdg.
        assert_eq!(config_path(None, None, true), None);
    }

    #[test]
    fn round_trip_toml() {
        let dir = std::env::temp_dir().join(format!("netward_settings_rt_{}", std::process::id()));
        cleanup(&dir);
        let path = dir.join("config.toml");
        let s = Settings {
            timeout_ms: 500,
            threads: 50,
            ports: "80,443".to_string(),
            start_ip: "10.0.0.1".to_string(),
            end_ip: "10.0.0.254".to_string(),
            only_alive: false,
            visible_columns: vec!["Ip".to_string(), "Porte".to_string()],
            ..Settings::default()
        };
        save_to(&path, &s).expect("salvataggio riuscito");
        let (loaded, msg) = load_from(&path);
        assert_eq!(loaded, s);
        assert!(msg.is_none());
        cleanup(&dir);
    }

    #[test]
    fn file_mancante_restituisce_default_senza_messaggio() {
        let path = std::env::temp_dir().join("netward_settings_mancante_config.toml");
        let _ = std::fs::remove_file(&path);
        let (s, msg) = load_from(&path);
        assert_eq!(s, Settings::default());
        assert!(msg.is_none());
    }

    #[test]
    fn toml_corrotto_restituisce_default_e_messaggio() {
        let dir =
            std::env::temp_dir().join(format!("netward_settings_corrotto_{}", std::process::id()));
        cleanup(&dir);
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join("config.toml");
        std::fs::write(&path, "questo non e un toml valido {{{").unwrap();
        let (s, msg) = load_from(&path);
        assert_eq!(s, Settings::default());
        let msg = msg.expect("messaggio presente");
        // Il messaggio deve stare su una sola riga, senza estratto del file
        // ne caratteri della freccia dell'errore della libreria.
        assert!(!msg.contains('\n'), "messaggio su piu righe: {msg}");
        assert!(!msg.contains("{{{"), "contiene l'estratto del file: {msg}");
        assert!(!msg.contains('^'), "contiene la freccia: {msg}");
        cleanup(&dir);
    }

    /// TOML corrotto su piu righe: il messaggio italiano e fissato per il
    /// solo thread di test (`with_language`, T7.7).
    #[test]
    fn toml_corrotto_su_piu_righe_messaggio_monoriga_con_numero_riga() {
        i18n::with_language("it", || {
            let dir = std::env::temp_dir()
                .join(format!("netward_settings_multiriga_{}", std::process::id()));
            cleanup(&dir);
            std::fs::create_dir_all(&dir).ok();
            let path = dir.join("config.toml");
            // Errore di sintassi alla riga 3 (doppio '=' dopo la chiave).
            std::fs::write(&path, "timeout_ms = 500\nthreads = 50\nthreads = = 50\n").unwrap();
            let (s, msg) = load_from(&path);
            assert_eq!(s, Settings::default());
            let msg = msg.expect("messaggio presente");
            assert!(!msg.contains('\n'), "messaggio su piu righe: {msg}");
            assert!(
                msg.contains(path.to_string_lossy().as_ref()),
                "manca il percorso: {msg}"
            );
            assert!(msg.contains("valori predefiniti"), "manca la frase: {msg}");
            assert!(msg.contains("(riga 3)"), "numero di riga sbagliato: {msg}");
            cleanup(&dir);
        });
    }

    /// TOML corrotto con accenti: il messaggio italiano e fissato per il
    /// solo thread di test (`with_language`, T7.7).
    #[test]
    fn toml_corrotto_con_accenti_non_panic_e_messaggio_monoriga() {
        i18n::with_language("it", || {
            let dir = std::env::temp_dir()
                .join(format!("netward_settings_accenti_{}", std::process::id()));
            cleanup(&dir);
            std::fs::create_dir_all(&dir).ok();
            let path = dir.join("config.toml");
            // Prima riga: commento con lettere accentate (UTF-8 multi-byte);
            // alla riga 2 un errore di sintassi. L'offset dello span cade dopo
            // i caratteri multi-byte: il calcolo della riga non deve panicare.
            std::fs::write(
                &path,
                "# città con accenti: perché, è, più\nthreads = = 50\n",
            )
            .unwrap();
            let (s, msg) = load_from(&path);
            assert_eq!(s, Settings::default());
            let msg = msg.expect("messaggio presente");
            assert!(!msg.contains('\n'), "messaggio su piu righe: {msg}");
            assert!(msg.contains("(riga 2)"), "numero di riga sbagliato: {msg}");
            cleanup(&dir);
        });
    }

    /// File illeggibile: il messaggio italiano e fissato per il solo thread
    /// di test (`with_language`, T7.7).
    #[test]
    fn file_illeggibile_messaggio_monoriga() {
        i18n::with_language("it", || {
            let dir = std::env::temp_dir().join(format!(
                "netward_settings_illeggibile_{}",
                std::process::id()
            ));
            cleanup(&dir);
            std::fs::create_dir_all(&dir).ok();
            let path = dir.join("config.toml");
            // Una directory al posto del file: la lettura fallisce (non e "mancante").
            std::fs::create_dir(&path).unwrap();
            let (s, msg) = load_from(&path);
            assert_eq!(s, Settings::default());
            let msg = msg.expect("messaggio presente");
            assert!(!msg.contains('\n'), "messaggio su piu righe: {msg}");
            assert!(msg.contains("non leggibili"), "frase attesa: {msg}");
            assert!(msg.contains("valori predefiniti"), "frase attesa: {msg}");
            cleanup(&dir);
        });
    }

    /// Messaggio di impostazioni non valide in inglese (T7.7): segnaposto
    /// `{path}` e `{line}` sostituiti, il dettaglio tecnico resta com'e.
    #[test]
    fn toml_corrotto_messaggio_in_inglese() {
        i18n::with_language("en", || {
            let dir =
                std::env::temp_dir().join(format!("netward_settings_en_{}", std::process::id()));
            cleanup(&dir);
            std::fs::create_dir_all(&dir).ok();
            let path = dir.join("config.toml");
            // Errore di sintassi alla riga 3 (doppio '=' dopo la chiave).
            std::fs::write(&path, "timeout_ms = 500\nthreads = 50\nthreads = = 50\n").unwrap();
            let (s, msg) = load_from(&path);
            assert_eq!(s, Settings::default());
            let msg = msg.expect("messaggio presente");
            assert_eq!(
                msg,
                format!(
                    "Invalid settings in {} (line 3): using default values.",
                    path.display()
                )
            );
            cleanup(&dir);
        });
    }

    #[test]
    fn campi_sconosciuti_vengono_ignorati() {
        let dir = std::env::temp_dir().join(format!(
            "netward_settings_sconosciuti_{}",
            std::process::id()
        ));
        cleanup(&dir);
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join("config.toml");
        std::fs::write(&path, "timeout_ms = 999\ncampo_futuro = \"ciao\"\n").unwrap();
        let (s, msg) = load_from(&path);
        assert!(msg.is_none());
        assert_eq!(s.timeout_ms, 999);
        // I campi assenti tornano ai valori predefiniti.
        assert_eq!(s.threads, 200);
        assert_eq!(s.ports, "22,80,443");
        cleanup(&dir);
    }

    #[test]
    fn campi_mancanti_usano_i_valori_predefiniti() {
        let dir =
            std::env::temp_dir().join(format!("netward_settings_mancanti_{}", std::process::id()));
        cleanup(&dir);
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join("config.toml");
        std::fs::write(&path, "timeout_ms = 500\n").unwrap();
        let (s, msg) = load_from(&path);
        assert!(msg.is_none());
        assert_eq!(s.timeout_ms, 500);
        assert_eq!(s.threads, 200);
        assert_eq!(s.ports, "22,80,443");
        assert_eq!(s.start_ip, "192.168.1.1");
        assert_eq!(s.end_ip, "192.168.1.254");
        assert!(s.only_alive);
        // I campi di rilevamento (T6.7c) assenti prendono i predefiniti del core.
        let d = ScanConfig::default();
        assert_eq!(s.tcp_probe, d.tcp_probe);
        assert_eq!(s.probe_ports, ports_to_text(&d.probe_ports));
        assert_eq!(s.retries, d.retries);
        assert_eq!(s.retry_timeout_ms, d.retry_timeout_ms);
        assert_eq!(s.arp_detect, d.arp_detect);
        // Il campo language (T7.5) assenti prende "auto".
        assert_eq!(s.language, "auto");
        cleanup(&dir);
    }

    /// Round-trip del campo `language` (T7.5): il valore scelto viene
    /// salvato e ricaricato invariato.
    #[test]
    fn round_trip_con_language() {
        let dir =
            std::env::temp_dir().join(format!("netward_settings_lang_{}", std::process::id()));
        cleanup(&dir);
        let path = dir.join("config.toml");
        let s = Settings {
            language: "it".to_string(),
            ..Settings::default()
        };
        save_to(&path, &s).expect("salvataggio riuscito");
        let (loaded, msg) = load_from(&path);
        assert_eq!(loaded, s);
        assert_eq!(loaded.language, "it");
        assert!(msg.is_none());
        cleanup(&dir);
    }

    /// File vecchio senza il campo `language` (T7.5): prende "auto".
    #[test]
    fn file_vecchio_senza_language_prende_auto() {
        let dir = std::env::temp_dir().join(format!(
            "netward_settings_lang_vecchio_{}",
            std::process::id()
        ));
        cleanup(&dir);
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join("config.toml");
        // File come prima di T7.5: nessun campo language.
        std::fs::write(&path, "timeout_ms = 500\nthreads = 50\n").unwrap();
        let (s, msg) = load_from(&path);
        assert!(msg.is_none());
        assert_eq!(s.language, "auto");
        cleanup(&dir);
    }

    /// Valore sconosciuto conservato (T7.5): la validazione avviene al
    /// momento dell'uso, non al caricamento.
    #[test]
    fn language_sconosciuto_conservato() {
        let dir =
            std::env::temp_dir().join(format!("netward_settings_lang_xx_{}", std::process::id()));
        cleanup(&dir);
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join("config.toml");
        std::fs::write(&path, "language = \"xx\"\n").unwrap();
        let (s, msg) = load_from(&path);
        assert!(msg.is_none());
        assert_eq!(s.language, "xx");
        cleanup(&dir);
    }

    #[test]
    fn valori_non_validi_preferences_torna_ai_default() {
        let s = Settings {
            threads: 0,
            ..Settings::default()
        };
        let (p, msg) = s.preferences();
        assert!(msg.is_some());
        let msg = msg.expect("messaggio presente");
        // Anche il messaggio dei valori incoerenti resta su una sola riga.
        assert!(!msg.contains('\n'), "messaggio su piu righe: {msg}");
        assert_eq!(p.timeout_ms, 1000);
        assert_eq!(p.threads, 200);
        assert_eq!(p.ports_text, "22,80,443");
    }

    #[test]
    fn colonne_sconosciute_vengono_ignorate() {
        let s = Settings {
            visible_columns: vec![
                "Ip".to_string(),
                "ColonnaFutura".to_string(),
                "Porte".to_string(),
            ],
            ..Settings::default()
        };
        assert_eq!(s.columns(), vec![Column::Ip, Column::Ports]);
    }

    #[test]
    fn elenco_colonne_vuoto_garantisce_almeno_una_colonna() {
        let s = Settings {
            visible_columns: vec![],
            ..Settings::default()
        };
        assert_eq!(s.columns(), vec![Column::Ip]);
        // Anche con soli nomi sconosciuti resta almeno una colonna.
        let s = Settings {
            visible_columns: vec!["Sconosciuta".to_string()],
            ..Settings::default()
        };
        assert_eq!(s.columns(), vec![Column::Ip]);
    }

    #[test]
    fn save_to_non_lascia_file_temporanei() {
        let dir =
            std::env::temp_dir().join(format!("netward_settings_temp_{}", std::process::id()));
        cleanup(&dir);
        let path = dir.join("config.toml");
        let s = Settings::default();
        save_to(&path, &s).expect("salvataggio riuscito");
        assert!(path.exists());
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(
            entries.len(),
            1,
            "nella directory deve esserci solo config.toml"
        );
        assert_eq!(
            entries[0].file_name().to_string_lossy().as_ref(),
            "config.toml"
        );
        cleanup(&dir);
    }

    #[test]
    fn from_app_e_columns_preservano_i_valori() {
        let prefs = Preferences {
            timeout_ms: 700,
            threads: 30,
            ports_text: "22".to_string(),
            tcp_probe: false,
            probe_ports_text: "80,443".to_string(),
            retries: 1,
            retry_timeout_ms: 1200,
            arp_detect: false,
        };
        let cols = [Column::Ip, Column::Status, Column::Ports];
        let s = Settings::from_app(&prefs, "10.1.1.1", "10.1.1.9", false, &cols);
        assert_eq!(s.timeout_ms, 700);
        assert_eq!(s.threads, 30);
        assert_eq!(s.ports, "22");
        assert_eq!(s.start_ip, "10.1.1.1");
        assert_eq!(s.end_ip, "10.1.1.9");
        assert!(!s.only_alive);
        assert!(!s.tcp_probe);
        assert_eq!(s.probe_ports, "80,443");
        assert_eq!(s.retries, 1);
        assert_eq!(s.retry_timeout_ms, 1200);
        assert!(!s.arp_detect);
        assert_eq!(
            s.visible_columns,
            vec!["Ip".to_string(), "Stato".to_string(), "Porte".to_string()]
        );
        // Round-trip colonne: i nomi tornano nelle Column giuste.
        assert_eq!(s.columns(), vec![Column::Ip, Column::Status, Column::Ports]);
    }

    #[test]
    fn default_esclude_banner_dalle_colonne_visibili() {
        let s = Settings::default();
        assert!(!s.visible_columns.contains(&"Banner".to_string()));
        assert_eq!(s.visible_columns.len(), 7);
        for name in ["Ip", "Stato", "RTT", "Hostname", "Porte", "MAC", "Vendor"] {
            assert!(
                s.visible_columns.contains(&name.to_string()),
                "colonna attesa nel default: {name}"
            );
        }
        // columns() riflette la stessa scelta.
        let cols = s.columns();
        assert!(!cols.contains(&Column::Banner));
        assert_eq!(cols.len(), 7);
    }

    #[test]
    fn file_con_soli_nomi_vecchi_le_nuove_colonne_restano_nascoste() {
        // config.toml salvato prima che MAC, Vendor e Banner esistessero.
        let dir =
            std::env::temp_dir().join(format!("netward_settings_vecchi_{}", std::process::id()));
        cleanup(&dir);
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            "visible_columns = [\"Ip\", \"Stato\", \"RTT\", \"Hostname\", \"Porte\"]\n",
        )
        .unwrap();
        let (s, msg) = load_from(&path);
        assert!(msg.is_none());
        // columns() non fallisce: i nomi vecchi sono validi, le nuove colonne
        // restano nascoste finche l'utente non le attiva.
        assert_eq!(
            s.columns(),
            vec![
                Column::Ip,
                Column::Status,
                Column::Rtt,
                Column::Hostname,
                Column::Ports
            ]
        );
        cleanup(&dir);
    }

    #[test]
    fn banner_visibile_se_presente_nel_file() {
        let dir =
            std::env::temp_dir().join(format!("netward_settings_banner_{}", std::process::id()));
        cleanup(&dir);
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join("config.toml");
        std::fs::write(&path, "visible_columns = [\"Ip\", \"Banner\"]\n").unwrap();
        let (s, msg) = load_from(&path);
        assert!(msg.is_none());
        assert_eq!(s.columns(), vec![Column::Ip, Column::Banner]);
        cleanup(&dir);
    }

    #[test]
    fn round_trip_con_le_otto_colonne() {
        let dir =
            std::env::temp_dir().join(format!("netward_settings_otto_{}", std::process::id()));
        cleanup(&dir);
        let path = dir.join("config.toml");
        // Salvate in ordine non canonico: columns() deve riportarle nell'ordine
        // canonico di ALL_COLUMNS.
        let s = Settings {
            visible_columns: [
                "Banner", "Ip", "Vendor", "Stato", "MAC", "RTT", "Porte", "Hostname",
            ]
            .iter()
            .map(|n| n.to_string())
            .collect(),
            ..Settings::default()
        };
        save_to(&path, &s).expect("salvataggio riuscito");
        let (loaded, msg) = load_from(&path);
        assert_eq!(loaded, s);
        assert!(msg.is_none());
        assert_eq!(loaded.columns(), ALL_COLUMNS.to_vec());
        cleanup(&dir);
    }

    #[test]
    fn round_trip_con_i_campi_di_rilevamento() {
        let dir = std::env::temp_dir().join(format!(
            "netward_settings_rilevamento_{}",
            std::process::id()
        ));
        cleanup(&dir);
        let path = dir.join("config.toml");
        let s = Settings {
            tcp_probe: false,
            probe_ports: "80,443".to_string(),
            retries: 5,
            retry_timeout_ms: 1500,
            arp_detect: false,
            ..Settings::default()
        };
        save_to(&path, &s).expect("salvataggio riuscito");
        let (loaded, msg) = load_from(&path);
        assert_eq!(loaded, s);
        assert!(msg.is_none());
        cleanup(&dir);
    }

    #[test]
    fn preferences_trasporta_i_campi_di_rilevamento() {
        let s = Settings {
            tcp_probe: false,
            probe_ports: "80,443".to_string(),
            retries: 3,
            retry_timeout_ms: 900,
            arp_detect: false,
            ..Settings::default()
        };
        let (p, msg) = s.preferences();
        assert!(msg.is_none());
        assert!(!p.tcp_probe);
        assert_eq!(p.probe_ports_text, "80,443");
        assert_eq!(p.retries, 3);
        assert_eq!(p.retry_timeout_ms, 900);
        assert!(!p.arp_detect);
    }
}
