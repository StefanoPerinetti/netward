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
use std::collections::BTreeMap;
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
    /// Theme chosen by the user (T9.2b): "auto" (follows the system),
    /// "dark" or "light". Old files without this field load with "auto".
    /// Unknown values are kept as-is: validation happens at the point of
    /// use (`theme::ThemeChoice::from_str` maps unknown values to Auto).
    #[serde(default = "default_theme")]
    pub theme: String,
    /// Window size and maximized state (T9.6). Flat fields, not a nested
    /// table: the TOML serializer requires values before tables. Old files
    /// without these fields load with the defaults (None, None, false).
    /// Values read from a hand-edited file (NaN, infinite, negative,
    /// absurd) never cause a panic: they are sanitized by
    /// `initial_window_size` and `fit_size_to_monitor` at the point of use.
    pub window_width: Option<f32>,
    pub window_height: Option<f32>,
    pub window_maximized: bool,
    /// Path of an ARP table file (T9.9-A): empty = use the system table.
    /// Old files without this field load with an empty string (struct-level
    /// `#[serde(default)]`). Placed before `column_widths`: the TOML
    /// serializer requires values before tables.
    pub arp_file: String,
    /// Column widths in points (T9.7-A): key = stable column name
    /// (`Column::name()`), value = width in points. Old files without
    /// this field load with an empty map (struct-level `#[serde(default)]`).
    /// Values from a hand-edited file (NaN, infinite, non-positive,
    /// absurd) are discarded by `sanitize_column_widths` at load time.
    /// Placed last: the TOML serializer requires values before tables.
    pub column_widths: BTreeMap<String, f32>,
}

/// Valore predefinito del campo `language`: "auto" (lingua del sistema).
fn default_language() -> String {
    "auto".to_string()
}

/// Default value of the `theme` field (T9.2b): "auto" (system theme).
fn default_theme() -> String {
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
            theme: default_theme(),
            // Window state (T9.6): no size saved, window not maximized.
            window_width: None,
            window_height: None,
            window_maximized: false,
            // ARP file (T9.9-A): empty = use the system ARP table.
            arp_file: String::new(),
            // Column widths (T9.7-A): empty until the user resizes columns.
            column_widths: BTreeMap::new(),
        }
    }
}

/// Default window size (T9.6): the one used before this feature existed.
pub const DEFAULT_WINDOW_WIDTH: f32 = 1000.0;
/// Default window height (T9.9-B3): 700 pt so the Preferences "Scan" tab
/// fits without a scrollbar at the default window size: 433
/// (`PREFS_CONTENT_HEIGHT`) + 224 (`PREFS_FIXED_HEIGHT`) + 24
/// (`PREFS_WINDOW_MARGIN`) = 681 <= 700.
pub const DEFAULT_WINDOW_HEIGHT: f32 = 700.0;
/// Minimum window size (T9.6): a window smaller than this is no longer
/// usable.
pub const MIN_WINDOW_WIDTH: f32 = 640.0;
pub const MIN_WINDOW_HEIGHT: f32 = 400.0;
/// Maximum window size per side (T9.6).
pub const MAX_WINDOW_SIZE: f32 = 16384.0;
/// Margin left around the window on the monitor (T9.6): the window
/// occupies at most 95% of the monitor.
const MONITOR_FIT_MARGIN: f32 = 0.95;

/// Keeps a saved dimension only if it is a finite positive number
/// (T9.6): NaN, infinite, zero and negative values (possible in a
/// hand-edited file) are discarded.
fn valid_dimension(value: Option<f32>) -> Option<f32> {
    value.filter(|v| v.is_finite() && *v > 0.0)
}

/// Initial window size to use at startup (T9.6). Invalid saved values
/// (NaN, infinite, <= 0) are discarded in favor of the default
/// (1000x700); valid values are clamped to [MIN, MAX] per side.
/// Pure function: no file, no egui.
pub fn initial_window_size(width: Option<f32>, height: Option<f32>) -> (f32, f32) {
    let w = valid_dimension(width).unwrap_or(DEFAULT_WINDOW_WIDTH);
    let h = valid_dimension(height).unwrap_or(DEFAULT_WINDOW_HEIGHT);
    (
        w.clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_SIZE),
        h.clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_SIZE),
    )
}

/// Reduces `size` so it fits on a monitor of `monitor_size` (T9.6).
/// Leaves about a 5% margin and never goes below MIN_WINDOW_SIZE,
/// except when the monitor itself is smaller than MIN (in that case
/// the monitor wins). If `monitor_size` is None (unknown monitor),
/// the size is returned unchanged. Pure function: no egui.
pub fn fit_size_to_monitor(size: (f32, f32), monitor_size: Option<(f32, f32)>) -> (f32, f32) {
    let Some((mw, mh)) = monitor_size else {
        return size;
    };
    if !(mw.is_finite() && mh.is_finite()) || mw <= 0.0 || mh <= 0.0 {
        return size;
    }
    let max_w = mw * MONITOR_FIT_MARGIN;
    let max_h = mh * MONITOR_FIT_MARGIN;
    (
        size.0.min(max_w).max(MIN_WINDOW_WIDTH.min(max_w)),
        size.1.min(max_h).max(MIN_WINDOW_HEIGHT.min(max_h)),
    )
}

/// Maximum column width accepted from a settings file (T9.7-A): a saved
/// width above this is absurd (hand-edited file) and is discarded.
const MAX_COLUMN_WIDTH: f32 = 2000.0;

/// Keeps only the usable saved column widths (T9.7-A): NaN, infinite,
/// non-positive and absurd (> MAX_COLUMN_WIDTH) values are discarded;
/// the others are kept unchanged. Pure function: no file, no egui.
pub fn sanitize_column_widths(widths: &BTreeMap<String, f32>) -> BTreeMap<String, f32> {
    widths
        .iter()
        .filter(|(_, v)| v.is_finite() && **v > 0.0 && **v <= MAX_COLUMN_WIDTH)
        .map(|(k, v)| (k.clone(), *v))
        .collect()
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
        Ok(mut s) => {
            // Column widths (T9.7-A): sanitized at load time, so absurd
            // values from a hand-edited file never reach the GUI. The
            // window fields are NOT sanitized here (they are sanitized at
            // the point of use, see `initial_window_size`).
            s.column_widths = sanitize_column_widths(&s.column_widths);
            (s, None)
        }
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
            arp_file_text: self.arp_file.clone(),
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
    /// Lo stesso vale per i campi della finestra (T9.6): `save_settings`
    /// li sovrascrive con lo stato tracciato della finestra. Lo stesso vale
    /// per le larghezze delle colonne (T9.7-A): mappa vuota, `save_settings`
    /// la sovrascrive con le larghezze tracciate dalla GUI.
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
            arp_file: prefs.arp_file_text.clone(),
            language: default_language(),
            theme: default_theme(),
            // Window state (T9.6): defaults, overwritten by `save_settings`.
            window_width: None,
            window_height: None,
            window_maximized: false,
            // Column widths (T9.7-A): empty map, overwritten by
            // `save_settings` with the widths tracked by the GUI (step C).
            column_widths: BTreeMap::new(),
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

    /// Old file without the `theme` field (T9.2b): loads with "auto".
    #[test]
    fn old_file_without_theme_loads_auto() {
        let dir = std::env::temp_dir().join(format!(
            "netward_settings_theme_vecchio_{}",
            std::process::id()
        ));
        cleanup(&dir);
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join("config.toml");
        // File as before T9.2b: no theme field.
        std::fs::write(&path, "timeout_ms = 500\nthreads = 50\n").unwrap();
        let (s, msg) = load_from(&path);
        assert!(msg.is_none());
        assert_eq!(s.theme, "auto");
        cleanup(&dir);
    }

    /// TOML round-trip of the `theme` field (T9.2b): the chosen value
    /// is saved and reloaded unchanged.
    #[test]
    fn round_trip_con_theme() {
        let dir =
            std::env::temp_dir().join(format!("netward_settings_theme_rt_{}", std::process::id()));
        cleanup(&dir);
        let path = dir.join("config.toml");
        let s = Settings {
            theme: "light".to_string(),
            ..Settings::default()
        };
        save_to(&path, &s).expect("salvataggio riuscito");
        let (loaded, msg) = load_from(&path);
        assert_eq!(loaded, s);
        assert_eq!(loaded.theme, "light");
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
            arp_file_text: "/tmp/arp.txt".to_string(),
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
        // T9.9-A: the ARP file text is copied into the settings field.
        assert_eq!(s.arp_file, "/tmp/arp.txt");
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

    /// Old file without the window fields (T9.6): loads with the defaults
    /// (None, None, false) and no error.
    #[test]
    fn old_file_without_window_fields_loads_with_defaults() {
        let dir = std::env::temp_dir().join(format!(
            "netward_settings_window_vecchio_{}",
            std::process::id()
        ));
        cleanup(&dir);
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join("config.toml");
        // File as before T9.6: no window fields.
        std::fs::write(&path, "timeout_ms = 500\nthreads = 50\n").unwrap();
        let (s, msg) = load_from(&path);
        assert!(msg.is_none());
        assert_eq!(s.window_width, None);
        assert_eq!(s.window_height, None);
        assert!(!s.window_maximized);
        cleanup(&dir);
    }

    /// TOML round-trip of the window fields (T9.6), including the default
    /// (None values are omitted from the file and come back as None).
    #[test]
    fn round_trip_window_fields() {
        let dir =
            std::env::temp_dir().join(format!("netward_settings_window_rt_{}", std::process::id()));
        cleanup(&dir);
        let path = dir.join("config.toml");
        let s = Settings {
            window_width: Some(1200.0),
            window_height: Some(800.0),
            window_maximized: true,
            ..Settings::default()
        };
        save_to(&path, &s).expect("salvataggio riuscito");
        let (loaded, msg) = load_from(&path);
        assert_eq!(loaded, s);
        assert_eq!(loaded.window_width, Some(1200.0));
        assert_eq!(loaded.window_height, Some(800.0));
        assert!(loaded.window_maximized);
        assert!(msg.is_none());
        // Default: None values are not written, they come back as None.
        let d = Settings::default();
        save_to(&path, &d).expect("salvataggio riuscito");
        let (loaded, msg) = load_from(&path);
        assert_eq!(loaded, d);
        assert_eq!(loaded.window_width, None);
        assert_eq!(loaded.window_height, None);
        assert!(!loaded.window_maximized);
        assert!(msg.is_none());
        cleanup(&dir);
    }

    /// `initial_window_size` (T9.6): invalid values (NaN, infinite, zero,
    /// negative) fall back to the default; valid values are clamped to
    /// [MIN, MAX]. Each axis is sanitized independently.
    #[test]
    fn initial_window_size_sanitizes_saved_values() {
        // No saved values: the defaults are used.
        assert_eq!(
            initial_window_size(None, None),
            (DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT)
        );
        // NaN, infinite, zero and negative: discarded, default used.
        assert_eq!(
            initial_window_size(Some(f32::NAN), Some(f32::INFINITY)),
            (DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT)
        );
        assert_eq!(
            initial_window_size(Some(0.0), Some(-5.0)),
            (DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT)
        );
        assert_eq!(
            initial_window_size(Some(f32::NEG_INFINITY), Some(0.0)),
            (DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT)
        );
        // Too small: clamped up to MIN (640x400).
        assert_eq!(initial_window_size(Some(10.0), Some(20.0)), (640.0, 400.0));
        // Too large: clamped down to MAX (16384).
        assert_eq!(
            initial_window_size(Some(99999.0), Some(1e9)),
            (16384.0, 16384.0)
        );
        // Valid values: unchanged.
        assert_eq!(
            initial_window_size(Some(1200.0), Some(800.0)),
            (1200.0, 800.0)
        );
        // Each axis is sanitized independently.
        assert_eq!(
            initial_window_size(Some(f32::NAN), Some(800.0)),
            (DEFAULT_WINDOW_WIDTH, 800.0)
        );
    }

    /// `fit_size_to_monitor` (T9.6): larger monitor (unchanged), smaller
    /// monitor (reduced with about a 5% margin), absent monitor
    /// (unchanged), monitor smaller than MIN (the monitor wins).
    #[test]
    fn fit_size_to_monitor_cases() {
        // Larger monitor: the size fits, unchanged.
        assert_eq!(
            fit_size_to_monitor((1000.0, 640.0), Some((1920.0, 1080.0))),
            (1000.0, 640.0)
        );
        // Smaller monitor: reduced to 95% of the monitor.
        assert_eq!(
            fit_size_to_monitor((1400.0, 800.0), Some((1280.0, 720.0))),
            (1216.0, 684.0)
        );
        // Absent monitor: nothing changes.
        assert_eq!(fit_size_to_monitor((1400.0, 800.0), None), (1400.0, 800.0));
        // Monitor smaller than MIN: the monitor wins (95% of it).
        assert_eq!(
            fit_size_to_monitor((1000.0, 640.0), Some((500.0, 300.0))),
            (475.0, 285.0)
        );
        // Invalid monitor dimensions: nothing changes.
        assert_eq!(
            fit_size_to_monitor((1000.0, 640.0), Some((f32::NAN, 1080.0))),
            (1000.0, 640.0)
        );
    }

    /// Round-trip of the `column_widths` field (T9.7-A): a map with a few
    /// columns is saved and reloaded unchanged.
    #[test]
    fn round_trip_column_widths() {
        let dir = std::env::temp_dir().join(format!(
            "netward_settings_colwidths_rt_{}",
            std::process::id()
        ));
        cleanup(&dir);
        let path = dir.join("config.toml");
        let mut widths = BTreeMap::new();
        widths.insert("Ip".to_string(), 130.0);
        widths.insert("Stato".to_string(), 95.25);
        widths.insert("RTT".to_string(), 60.0);
        let s = Settings {
            column_widths: widths,
            ..Settings::default()
        };
        save_to(&path, &s).expect("salvataggio riuscito");
        let (loaded, msg) = load_from(&path);
        assert_eq!(loaded, s);
        assert_eq!(loaded.column_widths.get("Ip"), Some(&130.0));
        assert_eq!(loaded.column_widths.get("Stato"), Some(&95.25));
        assert_eq!(loaded.column_widths.get("RTT"), Some(&60.0));
        assert!(msg.is_none());
        cleanup(&dir);
    }

    /// Old file without the `column_widths` field (T9.7-A): loads with an
    /// empty map and no error.
    #[test]
    fn old_file_without_column_widths_loads_empty_map() {
        let dir = std::env::temp_dir().join(format!(
            "netward_settings_colwidths_vecchio_{}",
            std::process::id()
        ));
        cleanup(&dir);
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join("config.toml");
        // File as before T9.7-A: no column_widths field.
        std::fs::write(&path, "timeout_ms = 500\nthreads = 50\n").unwrap();
        let (s, msg) = load_from(&path);
        assert!(msg.is_none());
        assert!(s.column_widths.is_empty());
        cleanup(&dir);
    }

    /// `sanitize_column_widths` (T9.7-A): NaN, infinite, zero, negative
    /// and absurd (> 2000) values are discarded; valid values are kept
    /// unchanged. The boundary 2000.0 is kept, just above is discarded.
    #[test]
    fn sanitize_column_widths_discards_invalid_values() {
        let mut widths = BTreeMap::new();
        widths.insert("nan".to_string(), f32::NAN);
        widths.insert("inf".to_string(), f32::INFINITY);
        widths.insert("zero".to_string(), 0.0);
        widths.insert("neg".to_string(), -5.0);
        widths.insert("huge".to_string(), 5000.0);
        widths.insert("ok".to_string(), 130.0);
        let out = sanitize_column_widths(&widths);
        assert_eq!(out.len(), 1);
        assert_eq!(out.get("ok"), Some(&130.0));
        // Boundary: exactly 2000.0 is kept, just above is discarded.
        let mut edge = BTreeMap::new();
        edge.insert("max".to_string(), 2000.0);
        edge.insert("over".to_string(), 2000.01);
        let out = sanitize_column_widths(&edge);
        assert_eq!(out.get("max"), Some(&2000.0));
        assert_eq!(out.get("over"), None);
    }

    /// T9.9-A: the `arp_file` field survives a save/load round-trip.
    #[test]
    fn round_trip_con_arp_file() {
        let dir =
            std::env::temp_dir().join(format!("netward_settings_arp_rt_{}", std::process::id()));
        cleanup(&dir);
        let path = dir.join("config.toml");
        let s = Settings {
            arp_file: "/tmp/arp.txt".to_string(),
            ..Settings::default()
        };
        save_to(&path, &s).expect("salvataggio riuscito");
        let (loaded, msg) = load_from(&path);
        assert_eq!(loaded, s);
        assert_eq!(loaded.arp_file, "/tmp/arp.txt");
        assert!(msg.is_none());
        cleanup(&dir);
    }

    /// T9.9-A: old file without the `arp_file` field loads with an empty
    /// string and no error.
    #[test]
    fn old_file_without_arp_file_loads_empty_string() {
        let dir = std::env::temp_dir().join(format!(
            "netward_settings_arp_vecchio_{}",
            std::process::id()
        ));
        cleanup(&dir);
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join("config.toml");
        // File as before T9.9-A: no arp_file field.
        std::fs::write(&path, "timeout_ms = 500\nthreads = 50\n").unwrap();
        let (s, msg) = load_from(&path);
        assert!(msg.is_none());
        assert_eq!(s.arp_file, "");
        cleanup(&dir);
    }

    /// T9.9-A: `arp_file` is copied into `arp_file_text` when Settings
    /// becomes Preferences, and back in `from_app`.
    #[test]
    fn arp_file_round_trip_between_settings_and_preferences() {
        let s = Settings {
            arp_file: "/tmp/arp.txt".to_string(),
            ..Settings::default()
        };
        let (p, msg) = s.preferences();
        assert!(msg.is_none());
        assert_eq!(p.arp_file_text, "/tmp/arp.txt");
        let cols = s.columns();
        let s2 = Settings::from_app(&p, "10.0.0.1", "10.0.0.254", s.only_alive, &cols);
        assert_eq!(s2.arp_file, "/tmp/arp.txt");
    }
}
