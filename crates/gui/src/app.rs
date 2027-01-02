//! Finestra principale: controlli di avvio, tabella dei risultati e barra di stato.
//!
//! Nessuna logica di filtro o ordinamento qui: vive tutta in `state.rs`.

use crate::settings::{self, Settings};
use crate::state::{
    build_target_string, cell_text, concurrency_warning, status_kind, AppState, Column,
    Preferences, ScanPhase, SortDir, StatusSeverity, ALL_COLUMNS, MAX_RETRIES,
    MAX_RETRY_TIMEOUT_MS, MAX_THREADS, MIN_RETRIES, MIN_RETRY_TIMEOUT_MS, MIN_THREADS,
};
use crate::theme::{self, ThemeChoice};
use crate::widgets;
use crate::worker::Worker;
use eframe::egui;
use egui_extras::{Column as TableColumn, TableBuilder};
use netward_core::{
    config::ScanConfig,
    export::{export, ExportFormat},
    i18n, limits,
    result::HostResult,
    target::parse_targets,
};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Stringa descrittiva delle colonne visibili: entra nell'id della tabella
/// cosi ogni combinazione di colonne ricorda le proprie larghezze. Usa
/// `Column::name()` (l'identificatore stabile, non tradotto): cambiare
/// lingua non azzera le larghezze ricordate (T7.5).
fn columns_signature(columns: &[Column]) -> String {
    columns
        .iter()
        .map(|c| c.name())
        .collect::<Vec<_>>()
        .join(",")
}

/// Minimo della larghezza dell'ultima colonna visibile, a seconda della
/// colonna. Dentro `ScrollArea::horizontal()` la colonna `remainder()`
/// spesso ottiene solo il suo minimo perche le colonne a larghezza fissa
/// riempiono gia la finestra: le colonne con testi lunghi (Banner, Vendor,
/// Hostname, Porte) hanno quindi bisogno di un minimo piu ampio per restare
/// leggibili dopo lo scorrimento orizzontale.
fn last_column_min_width(col: Column) -> f32 {
    match col {
        Column::Banner => 320.0,
        Column::Vendor => 160.0,
        Column::Hostname => 160.0,
        Column::Ports => 120.0,
        Column::Ip | Column::Status | Column::Rtt | Column::Mac => 80.0,
    }
}

/// Minimum width of a column when it is not the last one (T9.7-B): the
/// same `at_least` values `column_def` used before saved widths were
/// introduced. Pure function, tested.
fn column_min_width(col: Column) -> f32 {
    match col {
        Column::Ip => 60.0,
        Column::Status => 80.0,
        Column::Rtt => 50.0,
        Column::Hostname => 80.0,
        Column::Ports => 60.0,
        Column::Mac => 80.0,
        Column::Vendor => 80.0,
        Column::Banner => 80.0,
    }
}

/// Maximum saved column width accepted as an initial width (T9.7-B): a
/// saved width above this is absurd (hand-edited settings file) and the
/// default initial width is used instead.
const MAX_SAVED_COLUMN_WIDTH: f32 = 2000.0;

/// Initial width of a column when it is not the last one (T9.7-B): the
/// saved width when it is a finite value between the column minimum
/// (`column_min_width`) and `MAX_SAVED_COLUMN_WIDTH`, otherwise the
/// fixed default width used before saved widths existed. Pure function,
/// tested.
fn initial_column_width(col: Column, saved_width: Option<f32>) -> f32 {
    let default = match col {
        Column::Ip => 130.0,
        Column::Status => 96.0,
        Column::Rtt => 80.0,
        Column::Hostname => 220.0,
        Column::Ports => 120.0,
        Column::Mac => 140.0,
        Column::Vendor => 180.0,
        // Banner is the last column in canonical order: when visible it
        // is always last, so this branch is only defensive.
        Column::Banner => 180.0,
    };
    match saved_width {
        Some(w) if w.is_finite() && w >= column_min_width(col) && w <= MAX_SAVED_COLUMN_WIDTH => w,
        _ => default,
    }
}

/// Column definition: the last visible column uses `remainder()` to
/// absorb all the leftover space, with a minimum that depends on the
/// column (`last_column_min_width`); `saved_width` is ignored for it.
/// All the other columns have an initial width: the saved one when it is
/// valid (see `initial_column_width`), otherwise the fixed default.
/// `is_last` is computed in `show_table` from `state.visible_columns`
/// (a drawing detail). Widths stay in memory for the session; persistence
/// across column combinations goes through the table id.
fn column_def(col: Column, is_last: bool, saved_width: Option<f32>) -> TableColumn {
    if is_last {
        TableColumn::remainder().at_least(last_column_min_width(col))
    } else {
        TableColumn::initial(initial_column_width(col, saved_width)).at_least(column_min_width(col))
    }
}

/// T9.7-C3: what to do with the width measured from a column header.
/// `Save` stores the measured width, `Clear` removes any saved width
/// (the column is back to its default), `Ignore` keeps the state
/// unchanged (the measurement is not usable).
#[derive(Debug, Clone, Copy, PartialEq)]
enum ColumnWidthAction {
    /// Store this measured width.
    Save(f32),
    /// Remove the saved width: the measured width matches the default.
    Clear,
    /// The measurement is not usable (non-finite or non-positive).
    Ignore,
}

/// T9.7-C3: decides the action for a width measured from a column
/// header. A non-finite or non-positive measurement is ignored; a
/// measurement within 0.5 pt of the default initial width
/// (`initial_column_width(col, None)`) clears the saved width, so a
/// future change of the defaults applies to every user; any other
/// measurement is saved. Pure function, tested.
fn column_width_action(col: Column, measured: f32) -> ColumnWidthAction {
    if !measured.is_finite() || measured <= 0.0 {
        return ColumnWidthAction::Ignore;
    }
    if (measured - initial_column_width(col, None)).abs() < 0.5 {
        ColumnWidthAction::Clear
    } else {
        ColumnWidthAction::Save(measured)
    }
}

/// Header title of a column, in uppercase with the sort arrow: "IP ▲"
/// when the column is sorted ascending, "RTT ▼" when descending, no
/// arrow for the other columns or when nothing is sorted. The glyphs
/// U+25B2 / U+25BC are in the embedded fonts (T9.4b-D). Pure function
/// extracted from the header drawing so the arrow logic can be
/// unit-tested (T9.4).
fn column_header_title(col: Column, sort: Option<(Column, SortDir)>) -> String {
    let arrow = match sort {
        Some((c, SortDir::Asc)) if c == col => " ▲",
        Some((c, SortDir::Desc)) if c == col => " ▼",
        _ => "",
    };
    format!("{}{arrow}", col.label().to_uppercase())
}

/// True when `col` is the column currently sorted (T9.4b-D): used to
/// pick the accent color of the header text. Pure function, tested.
fn is_sorted_column(col: Column, sort: Option<(Column, SortDir)>) -> bool {
    sort.is_some_and(|(c, _)| c == col)
}

/// Frazione 0.0-1.0 per la barra di avanzamento; 0.0 se il totale non e noto.
fn progress_fraction(done: usize, total: usize) -> f32 {
    if total == 0 {
        0.0
    } else {
        (done as f32 / total as f32).clamp(0.0, 1.0)
    }
}

/// Color of the status bar dot (and of the Warning/Error text) for a
/// severity (T9.3b): Info = accent, Warning = warn, Error = error. The
/// color always comes from the palette, never a fixed `Color32`. Pure
/// function, tested for the dark and light palettes.
fn severity_color(p: &theme::Palette, s: StatusSeverity) -> egui::Color32 {
    match s {
        StatusSeverity::Info => p.accent,
        StatusSeverity::Warning => p.warn,
        StatusSeverity::Error => p.error,
    }
}

/// Numero di connessioni TCP simultanee per host da passare a
/// `limits::safe_concurrency`: il massimo tra le porte di scansione e le
/// porte di rilevamento TCP (contate solo se `tcp_probe` e attivo). Copia
/// della formula in `crates/core/src/scanner.rs` (start_scan) e
/// `crates/cli/src/run.rs`: il calcolo e identico in tre punti e il core
/// non espone un helper per non toccare l'API congelata, quindi la formula
/// e replicata qui. Con le sonde TCP attive per ogni host si aprono al
/// massimo `max(ports, probe_ports)` connect.
fn effective_concurrency(config: &ScanConfig) -> usize {
    let probe_fds = if config.tcp_probe {
        config.probe_ports.len()
    } else {
        0
    };
    config.ports.len().max(probe_fds)
}

/// Percorso di default per l'export: `~/netward.csv`. La home viene letta
/// dalle variabili d'ambiente (HOME su Unix, USERPROFILE su Windows); se
/// assente si usa la directory corrente.
fn default_export_path() -> String {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    Path::new(&home)
        .join("netward.csv")
        .to_string_lossy()
        .into_owned()
}

/// Percorso reale del file di configurazione dell'utente: legge HOME,
/// XDG_CONFIG_HOME e il sistema operativo di destinazione. Restituisce
/// `None` se non determinabile (manca la home e, fuori da macOS, anche
/// la variabile XDG).
fn default_config_path() -> Option<PathBuf> {
    settings::config_path(
        std::env::var("HOME").ok().as_deref(),
        std::env::var("XDG_CONFIG_HOME").ok().as_deref(),
        cfg!(target_os = "macos"),
    )
}

/// Reads the initial window state (size and maximized flag) from the
/// user settings file (T9.6). Used by `main` before creating the window,
/// reusing the same path as `App::new` (`default_config_path` +
/// `settings::load_structured`). An unreadable or invalid file simply
/// returns the defaults: the load message is shown only by `App::new`,
/// so there are no duplicate messages and no panic. Delegates to
/// `initial_window_state_from` with the real config path; the tests call
/// that internal function with a temporary path instead.
pub(crate) fn initial_window_state() -> (f32, f32, bool) {
    initial_window_state_from(default_config_path().as_deref())
}

/// T9.6: reads the initial window state from the settings file at `path`.
/// `None` means "no settings file": the defaults are used. An unreadable
/// or invalid file returns the defaults without panicking and without
/// producing a message (the load message is shown only by `App::new`, so
/// there are no duplicate messages). The size is always sanitized to
/// [MIN, MAX] by `settings::initial_window_size`. Split out from
/// `initial_window_state` so the tests can pass a temporary path and
/// never read the real user configuration.
fn initial_window_state_from(path: Option<&Path>) -> (f32, f32, bool) {
    let (s, _err) = match path {
        Some(p) => settings::load_structured(p),
        None => (Settings::default(), None),
    };
    let (width, height) = settings::initial_window_size(s.window_width, s.window_height);
    (width, height, s.window_maximized)
}

/// Etichetta mostrata per un formato di export nel ComboBox.
fn export_format_name(format: ExportFormat) -> &'static str {
    match format {
        ExportFormat::Csv => "CSV",
        ExportFormat::Json => "JSON",
        ExportFormat::Txt => "TXT",
    }
}

/// Estensione del file corrispondente al formato di export.
fn export_extension(format: ExportFormat) -> &'static str {
    match format {
        ExportFormat::Csv => "csv",
        ExportFormat::Json => "json",
        ExportFormat::Txt => "txt",
    }
}

/// Sostituisce l'estensione di `path` con quella del formato scelto.
/// Se il percorso (dopo trim) e vuoto, oppure la sua estensione non e una
/// tra csv, json e txt (senza distinzione di maiuscole), il percorso viene
/// restituito invariato.
fn path_with_format_extension(path: &str, format: ExportFormat) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return path.to_string();
    }
    let p = Path::new(trimmed);
    let known_extension = p.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
        ext.eq_ignore_ascii_case("csv")
            || ext.eq_ignore_ascii_case("json")
            || ext.eq_ignore_ascii_case("txt")
    });
    if known_extension {
        p.with_extension(export_extension(format))
            .to_string_lossy()
            .into_owned()
    } else {
        path.to_string()
    }
}

/// Punto di partenza per il dialog di sistema del file, ricavato dal campo
/// `export_path`: restituisce `(cartella, nome file)`. Se il percorso (dopo
/// trim) e vuoto, oppure la cartella non esiste, il nome diventa
/// `netward.<ext>` e la cartella e lasciata al sistema (`None`). Se il
/// percorso contiene solo il nome del file, il nome viene tenuto e la
/// cartella e lasciata al sistema.
fn dialog_start(path: &str, format: ExportFormat) -> (Option<PathBuf>, String) {
    let fallback = format!("netward.{}", export_extension(format));
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return (None, fallback);
    }
    let p = Path::new(trimmed);
    let Some(file_name) = p.file_name().and_then(|n| n.to_str()) else {
        return (None, fallback);
    };
    match p.parent() {
        // Solo nome del file (senza componente di directory): si tiene il
        // nome e la cartella di partenza resta al sistema.
        None => (None, file_name.to_string()),
        Some(dir) if dir.as_os_str().is_empty() => (None, file_name.to_string()),
        Some(dir) if dir.is_dir() => (Some(dir.to_path_buf()), file_name.to_string()),
        // Cartella inesistente: nome predefinito, cartella al sistema.
        _ => (None, fallback),
    }
}

/// Ordina le righe per indirizzo IP in ordine numerico (per ottetti, non
/// lessicale). L'export usa sempre tutte le righe, ordinate cosi.
fn sort_rows_by_ip(rows: &mut [HostResult]) {
    rows.sort_by(|a, b| match (&a.ip, &b.ip) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x.octets().cmp(&y.octets()),
        (IpAddr::V6(x), IpAddr::V6(y)) => x.octets().cmp(&y.octets()),
        (IpAddr::V4(_), IpAddr::V6(_)) => Ordering::Less,
        (IpAddr::V6(_), IpAddr::V4(_)) => Ordering::Greater,
    });
}

/// Scrive le righe nel file indicato nel formato richiesto.
fn write_export(
    rows: &[HostResult],
    format: ExportFormat,
    path: &Path,
) -> netward_core::Result<()> {
    let file = std::fs::File::create(path)?;
    let mut writer = std::io::BufWriter::new(file);
    export(rows, format, &mut writer)?;
    writer.flush()?;
    Ok(())
}

/// Voci del selettore della lingua nelle Preferenze (T7.5): "auto" (con
/// l'etichetta tradotta "Automatica"/"Automatic") seguita dalle lingue del
/// registro `i18n::languages()`, ciascuna col proprio nome nella propria
/// lingua. Funzione pura: si testa con `with_language`.
fn language_items() -> Vec<(String, String)> {
    let mut items = vec![("auto".to_string(), i18n::tr("gui_lang_auto"))];
    items.extend(
        i18n::languages()
            .into_iter()
            .map(|(code, name)| (code.to_string(), name.to_string())),
    );
    items
}

/// Entries of the theme selector (T9.2b): Automatic, Dark, Light, with
/// the labels from the language files. Pure function: tested with
/// `with_language`.
fn theme_items() -> Vec<(ThemeChoice, String)> {
    vec![
        (ThemeChoice::Auto, i18n::tr("gui_theme_auto")),
        (ThemeChoice::Dark, i18n::tr("gui_theme_dark")),
        (ThemeChoice::Light, i18n::tr("gui_theme_light")),
    ]
}

/// Label shown by the theme selector for the current choice (T9.2b).
fn theme_selected_label(choice: ThemeChoice) -> String {
    match choice {
        ThemeChoice::Auto => i18n::tr("gui_theme_auto"),
        ThemeChoice::Dark => i18n::tr("gui_theme_dark"),
        ThemeChoice::Light => i18n::tr("gui_theme_light"),
    }
}

/// T9.5-E: the "Export..." menu entry is enabled only when the scan has
/// finished and there are rows to export. A scan stopped with Stop still
/// reaches `Finished`, so it stays exportable. Pure function, tested.
fn export_enabled(phase: ScanPhase, has_rows: bool) -> bool {
    phase == ScanPhase::Finished && has_rows
}

/// Etichetta mostrata dal selettore per l'impostazione corrente: la voce
/// con codice uguale a `current`, oppure il valore grezzo se sconosciuto
/// (la validazione avviene al momento dell'uso, in `detect_language`).
fn language_selected_label(current: &str) -> String {
    language_items()
        .into_iter()
        .find(|(code, _)| code == current)
        .map(|(_, label)| label)
        .unwrap_or_else(|| current.to_string())
}

/// T9.2a: tab of the Preferences window. "Scanning" holds all the scan
/// fields and is the first (default) tab, since scan options change much
/// more often; "Application" holds the language selector (later the theme
/// and other app preferences). Remembered for the session only: never
/// saved to disk and never part of `Settings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum PrefsTab {
    #[default]
    Scanning,
    Application,
}

/// T9.2a: tab to keep after pressing "Apply". A validation error comes
/// from the scanning fields, so the window switches to the "Scanning"
/// tab to keep the error visible next to them; with valid input the
/// current tab is kept (the window closes anyway). Pure function so
/// the tab-switching rule can be unit-tested.
fn tab_after_apply(current: PrefsTab, validation_ok: bool) -> PrefsTab {
    if validation_ok {
        current
    } else {
        PrefsTab::Scanning
    }
}

/// T9.9-B2: full validation of the preferences draft used by the
/// "Apply" button: the config conversion (ports, threads, retries, ...)
/// plus the ARP table file check (T9.9-B1). Pure function, tested.
fn validate_prefs_draft(p: &Preferences) -> Result<(), String> {
    p.to_config().map(|_| ())?;
    p.validate_arp_file()
}

/// T9.5-D2: Esc closes the Preferences modal only when it is the topmost
/// modal, no popup (e.g. a ComboBox dropdown) is open and Esc was
/// pressed. With a dropdown open, Esc closes the dropdown first, not the
/// modal. Pure function so the rule can be unit-tested (all 8
/// combinations).
fn prefs_escape_closes(is_top_modal: bool, any_popup_open: bool, escape_pressed: bool) -> bool {
    is_top_modal && !any_popup_open && escape_pressed
}

/// T9.5-D3: fixed natural width of the Preferences tab content, so the
/// modal window keeps the same dimensions whichever tab is selected.
/// Measured with a headless egui pass (real fonts) on the "Scanning"
/// tab (the widest), in Italian and English: 622 pt in both languages.
/// The maximum rounded up to the next multiple of 10 is used.
const PREFS_CONTENT_WIDTH: f32 = 630.0;
/// T9.5-D3: fixed natural height of the Preferences tab content (see
/// `PREFS_CONTENT_WIDTH`). T9.9-B2: re-measured on the "Scanning" tab
/// with a headless egui pass (real fonts via `theme::install`, a 2000 pt
/// virtual window, several passes until the height is stable): 433 pt in
/// both languages, already a whole point. The tab content is wrapped in
/// a scroll area of this height, so the shorter "Application" tab
/// (74 pt) leaves empty space below instead of shrinking the window.
const PREFS_CONTENT_HEIGHT: f32 = 433.0;
/// T9.5-D3b: number of text lines reserved for the error message in
/// the Preferences modal. The space is always reserved (also when
/// there is no error), so the modal height never changes when Apply
/// fails or succeeds. Three lines are reserved because a ~200-character
/// validation error wraps to three lines at the modal width (measured
/// with the headless probe: two lines were exactly one line short).
const PREFS_ERROR_SLOT_LINES: usize = 3;
/// T9.5-D3c: fixed height of the Preferences modal outside the scrollable
/// tab content area: title, separators, tab selector, the reserved error
/// slot, the Apply/Cancel button row and the internal margins. Measured
/// with a headless egui pass (real fonts) on a very tall virtual window
/// (2000 pt), in Italian and English and on both tabs, once the egui area
/// sizing has settled: 223.03 pt in every combination, rounded up to the
/// next whole point.
const PREFS_FIXED_HEIGHT: f32 = 224.0;
/// T9.5-D3c: free space to leave between the modal and the window border,
/// so the modal never touches the edges on a short window.
const PREFS_WINDOW_MARGIN: f32 = 24.0;
/// T9.5-D3c: below this height the tab content is not shrunk any more; it
/// scrolls instead (the modal may then exceed the window on very short
/// windows, which is preferable to an unreadable sliver of content).
const PREFS_MIN_CONTENT_HEIGHT: f32 = 120.0;

/// T9.5-D3c: height of the Preferences tab content for a given app window
/// height. The content takes the window height minus the fixed modal
/// chrome (`PREFS_FIXED_HEIGHT`) and the free border margin
/// (`PREFS_WINDOW_MARGIN`), capped at the fixed natural height
/// (`PREFS_CONTENT_HEIGHT`) and floored at `PREFS_MIN_CONTENT_HEIGHT`, so
/// the whole modal (content + chrome) fits inside the window and scrolls
/// when there is not enough room. Pure function, tested.
fn prefs_content_height(window_height: f32) -> f32 {
    PREFS_CONTENT_HEIGHT
        .min(window_height - PREFS_FIXED_HEIGHT - PREFS_WINDOW_MARGIN)
        .max(PREFS_MIN_CONTENT_HEIGHT)
}

/// T9.6: window state to persist: the last "normal" inner size and the
/// maximized flag.
#[derive(Debug, Clone, Copy, PartialEq)]
struct WindowState {
    size: (f32, f32),
    maximized: bool,
}

/// Debounce duration for the window state saving (T9.6): the state must
/// remain stable for this long before writing to disk, so a resize drag
/// does not write on every frame.
const WINDOW_SAVE_DEBOUNCE: Duration = Duration::from_secs(1);

/// T9.6: debounce state for the window state saving. `pending` is the
/// state waiting to be saved together with the instant it first changed;
/// `saved` is the state last written to disk (used to avoid rewriting the
/// file when nothing changed). The logic is pure apart from the `Instant`
/// values passed in by the caller: testable without sleep.
#[derive(Debug, Clone)]
struct WindowSaveState {
    pending: Option<(WindowState, Instant)>,
    saved: Option<WindowState>,
}

impl WindowSaveState {
    /// New state with nothing pending; `saved` is the state already on
    /// disk (the one loaded from the settings file).
    fn new(saved: Option<WindowState>) -> Self {
        Self {
            pending: None,
            saved,
        }
    }

    /// Feeds the current window state at instant `now` (T9.6). Returns
    /// true when a save is due: the state has been stable (unchanged)
    /// for at least `debounce`. While the state keeps changing, the
    /// timer restarts on every change.
    fn update(&mut self, state: WindowState, now: Instant, debounce: Duration) -> bool {
        if self.saved == Some(state) {
            self.pending = None;
            return false;
        }
        match self.pending {
            Some((pending_state, since)) if pending_state == state => {
                now.saturating_duration_since(since) >= debounce
            }
            _ => {
                self.pending = Some((state, now));
                false
            }
        }
    }

    /// Records that `state` has been written to disk.
    fn mark_saved(&mut self, state: WindowState) {
        self.saved = Some(state);
        self.pending = None;
    }
}

/// Applicazione egui: possiede stato, worker e campi di input.
pub struct App {
    state: AppState,
    /// `None` se il runtime tokio non si e potuto creare: l'errore e in
    /// `state.status_message` e il tasto "Avvia" resta disabilitato.
    worker: Option<Worker>,
    start_ip: String,
    end_ip: String,
    /// Buffer locale del campo di ricerca: allineato a `state.text_filter`
    /// a ogni frame tramite `set_text_filter`.
    search_text: String,
    prefs: Preferences,
    /// Percorso del file di configurazione; `None` se non determinabile
    /// (manca la home e, fuori da macOS, anche XDG).
    config_path: Option<PathBuf>,
    /// Finestra "Esporta...": apertura, percorso del file e formato scelto.
    export_open: bool,
    export_path: String,
    export_format: ExportFormat,
    /// Finestra "Preferenze...": apertura, bozza modificabile ed eventuale
    /// errore di validazione mostrato dentro la finestra.
    prefs_open: bool,
    prefs_draft: Preferences,
    prefs_error: String,
    /// T9.2a: tab currently shown in the Preferences window. Session
    /// only (never saved to disk): reopening the window keeps the last
    /// choice instead of resetting to the first tab.
    prefs_tab: PrefsTab,
    /// Lingua scelta dall'utente (T7.5): "auto" oppure un codice lingua.
    /// Caricata dalle impostazioni all'avvio e aggiornata dal selettore
    /// nelle Preferenze; viene salvata con `save_settings`.
    language: String,
    /// Theme chosen by the user (T9.2b): loaded from the settings file
    /// at startup and updated by the selector in Preferences; saved by
    /// `save_settings`.
    theme: ThemeChoice,
    /// T9.6: last "normal" inner size of the window (not maximized, not
    /// fullscreen, not minimized). Initialized from the settings file and
    /// updated by `track_window_state`; saved by `save_settings`.
    last_normal_size: (f32, f32),
    /// T9.6: maximized state of the window, tracked from the viewport.
    window_maximized: bool,
    /// T9.6: one-shot flag for the monitor fit check (see
    /// `fit_window_to_monitor`).
    window_fit_checked: bool,
    /// T9.6: debounce state for the window state saving (see
    /// `WindowSaveState`).
    window_save: WindowSaveState,
}

/// Impostazioni caricate dal file con gli errori come dati strutturati
/// (T7.8): il testo dei messaggi viene costruito solo dopo, nella lingua
/// in uso (vedi `App::from_loaded`).
struct LoadedConfig {
    start_ip: String,
    end_ip: String,
    prefs: Preferences,
    only_alive: bool,
    visible_columns: Vec<Column>,
    /// Lingua scelta nel file ("auto" se assente o se il file e illeggibile).
    language: String,
    /// Theme chosen in the file (T9.2b): raw string, "auto" when the
    /// file is missing or unreadable.
    theme: String,
    /// Window size and maximized state (T9.6): None/None/false when the
    /// file is missing or unreadable.
    window_width: Option<f32>,
    window_height: Option<f32>,
    window_maximized: bool,
    /// Column widths (T9.7-C2): already sanitized by
    /// `settings::load_structured`; empty when the file is missing or
    /// unreadable.
    column_widths: BTreeMap<String, f32>,
    /// Errori di caricamento del file, senza testo (in ordine).
    load_errors: Vec<settings::LoadError>,
    /// Preferenze originali non valide, se la validazione e fallita.
    invalid_prefs: Option<Preferences>,
}

/// Carica le impostazioni da `config_path` senza formattare messaggi.
/// Senza percorso usa i valori predefiniti (nessun errore).
fn load_config(config_path: Option<&Path>) -> LoadedConfig {
    let mut start_ip = "192.168.1.1".to_string();
    let mut end_ip = "192.168.1.254".to_string();
    let mut prefs = Preferences::default();
    let mut only_alive = true;
    let mut visible_columns = Settings::default().columns();
    // Lingua (T7.5): "auto" finche un file di impostazioni non dice altro.
    let mut language = "auto".to_string();
    // Theme (T9.2b): "auto" until a settings file says otherwise.
    let mut theme = "auto".to_string();
    // Window state (T9.6): defaults until a settings file says otherwise.
    let mut window_width = None;
    let mut window_height = None;
    let mut window_maximized = false;
    // Column widths (T9.7-C2): empty until a settings file says otherwise.
    let mut column_widths = BTreeMap::new();
    let mut load_errors = Vec::new();
    let mut invalid_prefs = None;
    if let Some(path) = config_path {
        let (s, err) = settings::load_structured(path);
        if let Some(e) = err {
            load_errors.push(e);
        }
        let (p, invalid) = s.preferences_structured();
        invalid_prefs = invalid;
        // Calcolo i valori posseduti finche `s` e integro, poi muovo i campi.
        let cols = s.columns();
        let only = s.only_alive;
        start_ip = s.start_ip;
        end_ip = s.end_ip;
        language = s.language;
        theme = s.theme;
        window_width = s.window_width;
        window_height = s.window_height;
        window_maximized = s.window_maximized;
        column_widths = s.column_widths;
        prefs = p;
        only_alive = only;
        visible_columns = cols;
    }
    LoadedConfig {
        start_ip,
        end_ip,
        prefs,
        only_alive,
        visible_columns,
        language,
        theme,
        window_width,
        window_height,
        window_maximized,
        column_widths,
        load_errors,
        invalid_prefs,
    }
}

impl App {
    /// Crea l'app con i valori iniziali di default, usando il vero file di
    /// configurazione dell'utente. E il punto d'ingresso per `main.rs`;
    /// i test usano `with_config_path` per non toccare la cartella reale.
    ///
    /// T7.8: carica le impostazioni con errori strutturati, applica la
    /// lingua scelta (T7.5: `detect_language` risolve "auto" con la
    /// variabile `NETWARD_LANG` e la lingua del sistema) e solo dopo
    /// costruisce i messaggi (`from_loaded`), cosi il messaggio di avvio
    /// (file illeggibile, TOML corrotto, ...) e nella lingua dell'utente.
    /// La lingua globale viene cambiata solo qui: `with_config_path`
    /// (usata dai test) non la tocca, nei test si usa `i18n::with_language`.
    pub fn new() -> Self {
        let path = default_config_path();
        let loaded = load_config(path.as_deref());
        i18n::set_language(i18n::detect_language(None, Some(&loaded.language)));
        Self::from_loaded(loaded, path)
    }

    /// Crea l'app con i valori iniziali di default e un percorso di
    /// configurazione esplicito. Se il runtime non si crea, l'errore viene
    /// mostrato nella barra di stato senza panic. Con `config_path` a
    /// `None` non legge ne scrive nessun file (`save_settings` e un no-op).
    /// Le impostazioni salvate su file (se presenti) sovrascrivono i
    /// default; un file mancante o corrotto non blocca l'avvio e produce
    /// al piu un messaggio nella barra di stato.
    ///
    /// Comportamento invariato da T7.8: i messaggi sono costruiti nella
    /// lingua in uso al momento della chiamata (nei test e la lingua
    /// predefinita o fissata con `with_language`); la lingua globale non
    /// viene cambiata qui.
    ///
    /// Punto d'ingresso dei test (T7.8): `App::new` non lo usa piu perche
    /// deve applicare la lingua prima di costruire i messaggi; il codice di
    /// produzione usa `load_config` + `from_loaded` direttamente. Restano
    /// invariati comportamento e firma.
    #[cfg(test)]
    pub fn with_config_path(config_path: Option<PathBuf>) -> Self {
        let loaded = load_config(config_path.as_deref());
        Self::from_loaded(loaded, config_path)
    }

    /// Costruisce l'App dai dati caricati. Crea il worker (un solo
    /// runtime) e formatta i messaggi di avvio nella lingua in uso al
    /// momento della chiamata: `new` l'ha gia impostata da quella scelta
    /// dall'utente, `with_config_path` usa la lingua corrente.
    fn from_loaded(loaded: LoadedConfig, config_path: Option<PathBuf>) -> Self {
        let mut state = AppState::new();
        let worker = match Worker::new() {
            Ok(w) => Some(w),
            Err(e) => {
                // Prefisso tradotto (T7.7); il dettaglio tecnico resta
                // com'e nel segnaposto `{detail}`. Gravita Error (T9.3b).
                state.set_status(
                    StatusSeverity::Error,
                    i18n::tr_args("gui_runtime_start_failed", &[("detail", &e.to_string())]),
                );
                None
            }
        };
        // Messaggi di avvio, nella lingua in uso (T7.8).
        let mut messages: Vec<String> = Vec::new();
        if let Some(path) = &config_path {
            for err in &loaded.load_errors {
                messages.push(settings::format_load_error(err, path));
            }
            if let Some(invalid) = &loaded.invalid_prefs {
                messages.push(settings::format_prefs_error(invalid));
            }
        }
        state.set_only_alive(loaded.only_alive);
        state.visible_columns = loaded.visible_columns;
        // Column widths (T9.7-C2): the sanitized map from the settings
        // file replaces the empty in-memory one.
        state.set_column_widths(loaded.column_widths);
        if !messages.is_empty() {
            let msg = messages.join(" ");
            let merged = if state.status_message.is_empty() {
                msg
            } else {
                format!("{} {msg}", state.status_message)
            };
            // Startup messages (invalid config/preferences, unreadable
            // file) are warnings; an existing Error (e.g. the runtime
            // failed to start) keeps the Error severity (T9.3b).
            let severity = state.status_severity.max(StatusSeverity::Warning);
            state.set_status(severity, merged);
        }
        let prefs = loaded.prefs;
        // Window state (T9.6): the initial size is the sanitized one from
        // the settings file; it is also the starting point of the tracking
        // and of the debounce (a window that never changes is not rewritten).
        let initial_size = settings::initial_window_size(loaded.window_width, loaded.window_height);
        let initial_state = WindowState {
            size: initial_size,
            maximized: loaded.window_maximized,
        };
        Self {
            state,
            worker,
            start_ip: loaded.start_ip,
            end_ip: loaded.end_ip,
            search_text: String::new(),
            prefs: prefs.clone(),
            config_path,
            export_open: false,
            export_path: default_export_path(),
            export_format: ExportFormat::Csv,
            prefs_open: false,
            prefs_draft: prefs,
            prefs_error: String::new(),
            prefs_tab: PrefsTab::default(),
            language: loaded.language,
            theme: ThemeChoice::from_str(&loaded.theme),
            last_normal_size: initial_size,
            window_maximized: loaded.window_maximized,
            window_fit_checked: false,
            window_save: WindowSaveState::new(Some(initial_state)),
        }
    }

    /// Salva le impostazioni correnti sul file di configurazione. Gli errori
    /// di salvataggio vanno in `status_message` senza panic. Se il percorso
    /// non e determinabile non fa nulla. La lingua scelta (T7.5) viene
    /// scritta nel file: `Settings::from_app` usa il predefinito "auto",
    /// qui si sovrascrive con `self.language`.
    fn save_settings(&mut self) {
        let Some(path) = self.config_path.clone() else {
            return;
        };
        let mut s = Settings::from_app(
            &self.prefs,
            &self.start_ip,
            &self.end_ip,
            self.state.only_alive,
            &self.state.visible_columns,
        );
        s.language = self.language.clone();
        // Theme (T9.2b): the chosen theme, like the language above.
        s.theme = self.theme.as_str().to_string();
        // Window state (T9.6): the last "normal" size and the maximized
        // flag. No other setting value is touched here.
        s.window_width = Some(self.last_normal_size.0);
        s.window_height = Some(self.last_normal_size.1);
        s.window_maximized = self.window_maximized;
        // Column widths (T9.7-C2): the widths tracked by the GUI, so a
        // save does not wipe the widths already stored in the file.
        s.column_widths = self.state.column_widths().clone();
        if let Err(e) = settings::save_to(&path, &s) {
            // Prefisso tradotto (T7.7); il dettaglio (gia tradotto da
            // `settings::save_to`) resta com'e nel segnaposto `{detail}`.
            // Gravita Error (T9.3b).
            self.state.set_status(
                StatusSeverity::Error,
                i18n::tr_args("gui_prefs_save_failed", &[("detail", &e)]),
            );
        }
    }

    /// T9.6: tracks the window state (last "normal" inner size and
    /// maximized flag) from the viewport info of the current frame.
    /// Minimized, fullscreen and maximized frames do not update the
    /// size: the last "normal" size is kept, so un-maximizing returns
    /// to it. The maximized flag is updated only when the platform
    /// reports it (on Wayland it may always be unknown).
    fn track_window_state(&mut self, ctx: &egui::Context) {
        let viewport = ctx.input(|i| i.viewport().clone());
        if let Some(maximized) = viewport.maximized {
            self.window_maximized = maximized;
        }
        let normal = viewport.maximized != Some(true)
            && viewport.minimized != Some(true)
            && viewport.fullscreen != Some(true);
        if !normal {
            return;
        }
        if let Some(rect) = viewport.inner_rect {
            let size = (rect.width(), rect.height());
            if size.0.is_finite() && size.1.is_finite() && size.0 > 0.0 && size.1 > 0.0 {
                self.last_normal_size = size;
            }
        }
    }

    /// T9.6: one-shot check after the first frames that the window fits
    /// on the current monitor. If the window is not maximized and its
    /// size exceeds the size reduced for the monitor (about a 5%
    /// margin), a smaller inner size is requested. The check happens at
    /// most once per run: later resizes are the user's choice. Frames
    /// without enough data (maximized, fullscreen, minimized, unknown
    /// monitor or window size) leave the flag set for a later frame.
    fn fit_window_to_monitor(&mut self, ctx: &egui::Context) {
        if self.window_fit_checked {
            return;
        }
        let viewport = ctx.input(|i| i.viewport().clone());
        if viewport.maximized == Some(true)
            || viewport.fullscreen == Some(true)
            || viewport.minimized == Some(true)
        {
            return;
        }
        let (Some(monitor_size), Some(inner_rect)) = (viewport.monitor_size, viewport.inner_rect)
        else {
            return;
        };
        self.window_fit_checked = true;
        let size = (inner_rect.width(), inner_rect.height());
        let fitted = settings::fit_size_to_monitor(size, Some((monitor_size.x, monitor_size.y)));
        if fitted != size {
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(
                fitted.0, fitted.1,
            )));
        }
    }

    /// T9.6: saves the window state when it has been stable for about
    /// one second (debounce, see `WindowSaveState`). While a change is
    /// pending, a repaint is requested after the debounce so the save
    /// happens even when the window is otherwise idle.
    fn maybe_save_window_state(&mut self, ctx: &egui::Context) {
        let state = WindowState {
            size: self.last_normal_size,
            maximized: self.window_maximized,
        };
        let due = self
            .window_save
            .update(state, Instant::now(), WINDOW_SAVE_DEBOUNCE);
        if due {
            self.save_settings();
            self.window_save.mark_saved(state);
        } else if self.window_save.pending.is_some() {
            ctx.request_repaint_after(WINDOW_SAVE_DEBOUNCE);
        }
    }

    /// Applica gli eventi pendenti del worker allo stato, senza bloccare.
    /// Il worker viene preso in prestito temporaneo per evitare conflitti
    /// di borrow con `self.state`.
    ///
    /// T9.9-C2: when the phase transitions to `Finished` (also after a
    /// Stop), the "no MAC found" hint is applied once, after the worker
    /// has been put back.
    fn poll_events(&mut self) {
        let was_finished = self.state.phase == ScanPhase::Finished;
        if let Some(mut worker) = self.worker.take() {
            for event in worker.poll(500) {
                self.state.apply_event(event);
            }
            self.worker = Some(worker);
        }
        if !was_finished && self.state.phase == ScanPhase::Finished {
            self.apply_arp_hint_after_scan(cfg!(target_os = "macos"));
        }
    }

    /// T9.9-C2: applies the "no MAC found" hint after a scan reaches
    /// `Finished`. Separated from `poll_events` so the rule can be
    /// unit-tested: the hint depends on the platform (`is_macos`) and on
    /// whether an ARP table file is set in the preferences.
    fn apply_arp_hint_after_scan(&mut self, is_macos: bool) {
        self.state
            .apply_arp_hint(!self.prefs.arp_file_text.trim().is_empty(), is_macos);
    }

    /// Validazione e avvio della scansione: ogni passo fallibile scrive
    /// l'errore in `status_message` senza avviare nulla.
    fn start_scan(&mut self, ctx: &egui::Context) {
        let target = build_target_string(&self.start_ip, &self.end_ip);
        let targets = match parse_targets(&target) {
            Ok(t) => t,
            Err(e) => {
                // Errore del core tradotto nella lingua in uso (T7.3).
                // Gravita Error (T9.3b).
                self.state
                    .set_status(StatusSeverity::Error, i18n::describe_error(&e));
                return;
            }
        };
        let config = match self.prefs.to_config() {
            Ok(c) => c,
            Err(e) => {
                // Gravita Error (T9.3b).
                self.state.set_status(StatusSeverity::Error, e);
                return;
            }
        };
        let Some(worker) = self.worker.as_mut() else {
            // Gravita Error (T9.3b).
            self.state
                .set_status(StatusSeverity::Error, i18n::tr("gui_runtime_unavailable"));
            return;
        };
        // Avviso di concorrenza ridotta per il limite di file aperti: il
        // tracing::warn! del core non e visibile (manca un subscriber), quindi
        // lo si mostra nella barra di stato. Si calcola prima di avviare
        // (config viene mosso in worker.start) e si imposta dopo begin_scan,
        // che svuota status_message. La formula e identica a quella di
        // scanner.rs (start_scan) e cli/run.rs: limite effettivo dei file
        // (effective_fd_limit, su Windows illimitato) e massimo tra porte e
        // sonde TCP (effective_concurrency).
        let limit = limits::effective_fd_limit();
        let effective = limits::safe_concurrency(
            config.max_concurrency,
            limit,
            effective_concurrency(&config),
        );
        let warning = concurrency_warning(config.max_concurrency, effective);
        worker.start(targets, config, ctx.clone());
        self.state.begin_scan();
        if let Some(msg) = warning {
            // Reduced concurrency is a warning (T9.3b), set after
            // begin_scan which clears the status bar.
            self.state.set_status(StatusSeverity::Warning, msg);
        }
    }

    /// Richiede l'interruzione: il worker cancella il token e lo stato
    /// passa a Stopping (il Finished arrivera dagli eventi).
    fn stop_scan(&mut self) {
        if let Some(worker) = self.worker.as_ref() {
            worker.stop();
        }
        self.state.phase = ScanPhase::Stopping;
    }

    /// Applica la lingua scelta nelle Preferenze (T7.5): aggiorna
    /// `language` ("auto" o il codice), cambia subito la lingua in uso
    /// (`detect_language` risolve "auto" con `NETWARD_LANG` e la lingua del
    /// sistema) e salva le impostazioni. Chiamata solo dalla UI: i test non
    /// devono cambiare la lingua globale (usano `i18n::with_language`).
    fn set_language(&mut self, code: &str) {
        self.language = code.to_string();
        i18n::set_language(i18n::detect_language(None, Some(&self.language)));
        self.save_settings();
    }

    /// The theme choice loaded from the settings file (T9.2b). `main`
    /// applies it to the egui context right after creating the App.
    pub fn theme_choice(&self) -> ThemeChoice {
        self.theme
    }

    /// Applies the theme chosen in Preferences (T9.2b): updates
    /// `theme`, applies it to the egui context immediately and saves
    /// the settings (like the language: Cancel does not undo it).
    fn set_theme(&mut self, ctx: &egui::Context, choice: ThemeChoice) {
        if self.theme == choice {
            return;
        }
        self.theme = choice;
        theme::apply_choice(ctx, choice);
        self.save_settings();
    }

    /// Pannello superiore: campi IP, pulsanti Avvia/Ferma e avanzamento.
    fn show_top_panel(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let phase = self.state.phase;
        let can_start = !matches!(phase, ScanPhase::Running | ScanPhase::Stopping);
        let can_stop = phase == ScanPhase::Running;
        // Palette for the semantic colors (T9.3).
        let p = theme::palette(ui.visuals().dark_mode);
        ui.horizontal(|ui| {
            // Start IP: small uppercase label above the monospace field.
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new(
                        i18n::tr("gui_top_start_ip")
                            .to_uppercase()
                            .trim_end_matches(':')
                            .to_string(),
                    )
                    .small()
                    .color(p.muted),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.start_ip)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(170.0)
                        .min_size(egui::vec2(170.0, 34.0)),
                );
            });
            // End IP: same layout.
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new(
                        i18n::tr("gui_top_end_ip")
                            .to_uppercase()
                            .trim_end_matches(':')
                            .to_string(),
                    )
                    .small()
                    .color(p.muted),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.end_ip)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(170.0)
                        .min_size(egui::vec2(170.0, 34.0)),
                );
            });
            // Start/Stop on the right (flexible space before them). Added in
            // reverse visual order inside the right-to-left layout: Stop
            // rightmost, then Start to its left. The block is added after the
            // IP fields, so the row has already grown to their height, and
            // `Align::BOTTOM` puts the buttons' bottom edge on the fields'
            // bottom edge (T9.3 fix; `Align::Center` left them ~18 pt higher).
            ui.with_layout(egui::Layout::right_to_left(egui::Align::BOTTOM), |ui| {
                if widgets::danger_outline_button(ui, &i18n::tr("gui_scan_stop"), can_stop)
                    .clicked()
                {
                    self.stop_scan();
                }
                if widgets::primary_button(ui, &i18n::tr("gui_scan_start"), can_start).clicked() {
                    self.save_settings();
                    self.start_scan(ctx);
                }
            });
        });
        // Thin progress bar with percentage and count on the right. The
        // reserved text is the widest the trailing text can be, so the bar
        // keeps a stable width while the scan progresses (T9.3 fix).
        let done = self.state.done;
        let total = self.state.total;
        widgets::progress_bar(
            ui,
            progress_fraction(done, total),
            &widgets::progress_trailing_text(done, total),
            &widgets::progress_reserved_text(total),
        );
    }

    /// Barra dei filtri: interruttore "Solo host vivi", ricerca testo e menu
    /// "Colonne" per mostrare/nascondere le colonne (almeno una resta
    /// sempre visibile).
    fn show_filter_bar(&mut self, ui: &mut egui::Ui) {
        // Palette for the semantic colors (T9.3).
        let p = theme::palette(ui.visuals().dark_mode);
        ui.horizontal(|ui| {
            // Toggle switch instead of the "Only alive hosts" checkbox.
            let mut only_alive = self.state.only_alive;
            if widgets::toggle_switch(ui, &mut only_alive, &i18n::tr("gui_filter_only_alive"))
                .changed()
            {
                self.state.set_only_alive(only_alive);
                self.save_settings();
            }
            // Search field with a hint instead of the "Search:" label.
            ui.add(
                egui::TextEdit::singleline(&mut self.search_text)
                    .hint_text(i18n::tr("gui_filter_search_hint"))
                    .desired_width(280.0),
            );
            if self.search_text != self.state.text_filter {
                self.state.set_text_filter(self.search_text.clone());
            }
            ui.menu_button(i18n::tr("gui_menu_columns"), |ui| {
                // I cambi vengono raccolti dentro il ciclo e applicati dopo,
                // per evitare conflitti di borrow su `visible_columns`.
                let mut toggled: Vec<Column> = Vec::new();
                for &col in ALL_COLUMNS.iter() {
                    let is_visible = self.state.visible_columns.contains(&col);
                    // La checkbox si blocca solo se la colonna e visibile ed
                    // e l'unica visibile: le colonne nascoste restano sempre
                    // riattivabili.
                    let locked = is_visible && self.state.visible_columns.len() == 1;
                    let mut checked = is_visible;
                    if ui
                        .add_enabled(!locked, egui::Checkbox::new(&mut checked, col.label()))
                        .changed()
                    {
                        toggled.push(col);
                    }
                }
                // `AppState::toggle_column` ripristina l'ordine canonico.
                let any_changed = !toggled.is_empty();
                for col in toggled {
                    self.state.toggle_column(col);
                }
                if any_changed {
                    self.save_settings();
                }
            });
            // Running indicator on the right, only while scanning.
            if self.state.phase == ScanPhase::Running {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    // Text added first so it ends up rightmost; the dot to
                    // its left.
                    ui.colored_label(p.accent, i18n::tr("gui_scan_running"));
                    let (dot_rect, _) =
                        ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot_rect.center(), 4.0, p.accent);
                });
            }
        });
    }

    /// Tabella centrale con righe virtualizzate sugli indici di `state.view()`.
    /// Colonne ridimensionabili trascinando il bordo dell'intestazione: le
    /// larghezze sono ricordate per ogni combinazione di colonne visibili
    /// tramite l'id della tabella (id_salt con la firma delle colonne).
    fn show_table(&mut self, ui: &mut egui::Ui) {
        // Copia gli indici prima di disegnare: state.view() prende &mut self.
        let view: Vec<usize> = self.state.view().to_vec();
        let columns = self.state.visible_columns.clone();
        let sort = self.state.sort;
        // Il colore va letto prima: TableBuilder tiene ui borrowato mutabilmente.
        let text_color = ui.style().visuals.text_color();
        // Palette for the semantic colors (T9.2b): read before the
        // closures borrow `ui`.
        let palette = theme::palette(ui.visuals().dark_mode);
        // Clic sull'intestazione raccolto qui e applicato dopo la tabella,
        // per non borroware state mutabilmente dentro la closure.
        let mut sort_click: Option<Column> = None;
        // T9.7-C3b: column widths measured from the table body
        // (`TableBody::widths()`), collected here (same pattern as
        // `sort_click`) and applied after the table.
        let mut measured_widths: Vec<(Column, f32)> = Vec::new();
        // T9.7-C3: saved widths read before the closures borrow `self`.
        let saved: Vec<Option<f32>> = columns
            .iter()
            .map(|c| self.state.column_width(*c))
            .collect();
        // Stile di scorrimento "solid" per questa area: quando la barra e
        // necessaria e ben visibile e riconoscibile, non una sottile barra
        // fluttuante che si ingrandisce solo al passaggio del mouse.
        ui.style_mut().spacing.scroll = egui::style::ScrollStyle::solid();
        // Area scorrevole orizzontale: quando la somma delle larghezze delle
        // colonne supera quella della finestra, la tabella scorre in
        // orizzontale. Intestazione e corpo sono entrambi dentro l'area,
        // quindi l'intestazione scorre insieme alle righe. La barra verticale
        // delle righe virtualizzate continua a funzionare: il corpo della
        // tabella ha il suo ScrollArea verticale, vincolato all'altezza
        // disponibile dall'area orizzontale, che quindi non lo fa crescere
        // oltre la finestra. La barra orizzontale appare solo quando serve
        // (colonne piu larghe della finestra) e sparisce se tutte le colonne
        // entrano nella finestra.
        // T9.4b-E: the table lives inside a "card": a rounded frame with
        // the card fill and a 1 pt border, so the table does not touch the
        // panel edges. The style changes below apply only inside the card:
        // `Ui::style_mut` is clone-on-write and affects this `Ui` and its
        // children only, never the panels around it.
        egui::Frame::new()
            .fill(palette.card)
            .stroke(egui::Stroke::new(1.0, palette.border))
            .corner_radius(egui::CornerRadius::same(6))
            .inner_margin(egui::Margin::same(1))
            .show(ui, |ui| {
                // T9.4b-E: lighter lines between the columns, only inside
                // the card. In egui_extras 0.38.1 every column of a
                // resizable table is separated by a resize line, painted
                // with these three strokes: the idle line falls back to
                // `noninteractive.bg_stroke` (`Visuals::table_resize_stroke`),
                // the hover highlight fades to `hovered.fg_stroke` and the
                // drag highlight uses `active.fg_stroke`
                // (`Ui::resize_line_stroke`).
                let v = &mut ui.style_mut().visuals.widgets;
                v.noninteractive.bg_stroke =
                    egui::Stroke::new(1.0, palette.border.gamma_multiply(0.45));
                v.hovered.fg_stroke = egui::Stroke::new(1.5, palette.accent.gamma_multiply(0.6));
                v.active.fg_stroke = egui::Stroke::new(2.0, palette.accent);
                egui::ScrollArea::horizontal()
                    .scroll_bar_visibility(
                        egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded,
                    )
                    // `auto_shrink([false, false])`: l'area non si restringe al
                    // contenuto, cosi la barra orizzontale resta sul bordo inferiore
                    // dell'area tabella (sopra la barra di stato) anche con poche
                    // righe, invece di comparire subito sotto l'ultima riga.
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let mut table = TableBuilder::new(ui)
                            .striped(true)
                            .resizable(true)
                            // T9.4b-C0: center the cell contents vertically. The
                            // default cell layout is top-down, which sticks the text
                            // to the top of the 30 pt rows and the 36 pt header.
                            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                            // Il corpo della tabella occupa tutta l'altezza disponibile
                            // invece di restringersi al numero di righe: egui_extras 0.29
                            // passa questa opzione alla ScrollArea verticale interna, che
                            // cosi non si riduce al contenuto (5 righe come 255).
                            .auto_shrink([false, false])
                            .id_salt(format!("results:{}", columns_signature(&columns)));
                        // L'ultima colonna visibile usa remainder: la si individua da
                        // `visible_columns` (dettaglio di disegno, nessuna logica nuova).
                        let last_col = columns.last().copied();
                        for (i, &col) in columns.iter().enumerate() {
                            // T9.7-C3: the saved width is used as the
                            // initial width (ignored for the last column).
                            table = table.column(column_def(col, last_col == Some(col), saved[i]));
                        }
                        table
                            .header(36.0, |mut header| {
                                for &col in &columns {
                                    header.col(|ui| {
                                        // T9.4b-D: header background, painted before
                                        // the label. T9.4b-E2: the rect also covers the
                                        // table's cell margins vertically, so no
                                        // card-colored gap shows above the header (the
                                        // gap measured 2 pt, equal to `cell_margin.top`)
                                        // or below it. It reaches the top of the card
                                        // content, never the 1 pt border. The
                                        // horizontal expansion by half the item spacing
                                        // is unchanged (no stripes between the cells).
                                        // The palette is read before `ui` (see
                                        // `palette` above).
                                        let cell_margin = ui.visuals().table.cell_margin;
                                        let mut rect = ui.max_rect();
                                        rect.min.x -= ui.spacing().item_spacing.x / 2.0;
                                        rect.max.x += ui.spacing().item_spacing.x / 2.0;
                                        rect.min.y -= cell_margin.top as f32;
                                        rect.max.y += cell_margin.bottom as f32;
                                        ui.painter().rect_filled(rect, 0.0, palette.header);
                                        // Etichetta tradotta (T7.5): l'id della
                                        // tabella usa invece `columns_signature`,
                                        // basata su `name()` (stabile tra le lingue).
                                        let title = column_header_title(col, sort);
                                        // T9.4b-D: small uppercase text (the title is
                                        // already uppercase with the ▲/▼ arrow); the
                                        // sorted column uses the accent color, the
                                        // others the muted color. The header has a
                                        // fixed height (36.0), so a long title is
                                        // truncated to one line with "...". The
                                        // clickable label keeps the sort-on-click
                                        // behavior (the arrows stay inside the title)
                                        // and shows the full title as a tooltip on
                                        // hover, but only when the text is actually
                                        // elided.
                                        let header_color = if is_sorted_column(col, sort) {
                                            palette.accent
                                        } else {
                                            palette.muted
                                        };
                                        let response = ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(title)
                                                    .small()
                                                    .color(header_color),
                                            )
                                            .truncate()
                                            .sense(egui::Sense::click()),
                                        );
                                        if response.clicked() {
                                            sort_click = Some(col);
                                        }
                                    });
                                }
                            })
                            .body(|body| {
                                // T9.7-C3b: the real column widths come from
                                // `TableBody::widths()` (inner widths, without
                                // cell margins and column lines, one per column,
                                // in column order, read from the table state).
                                // The C3 header rect was the content min_rect,
                                // not the column width. The values are copied
                                // into `measured_widths` before `body` is moved
                                // into `rows`, because `widths` is an immutable
                                // borrow of `body`.
                                let widths = body.widths();
                                if widths.len() == columns.len() {
                                    for (i, &col) in columns.iter().enumerate() {
                                        // The last visible column is a remainder:
                                        // not resizable, not saved.
                                        if last_col != Some(col) {
                                            measured_widths.push((col, widths[i]));
                                        }
                                    }
                                }
                                body.rows(30.0, view.len(), |mut row| {
                                    let idx = view[row.index()];
                                    let alive = self.state.rows[idx].is_alive();
                                    let color = if alive { text_color } else { palette.dead };
                                    for &col in &columns {
                                        let text = cell_text(&self.state.rows[idx], col);
                                        row.col(|ui| {
                                            // Status pill (T9.4b-C): the Status cell
                                            // is a capsule badge drawn by
                                            // `widgets::status_pill` (the color comes
                                            // from the palette, the text is measured,
                                            // never truncated). The other columns
                                            // keep the plain label below.
                                            if col == Column::Status {
                                                widgets::status_pill(
                                                    ui,
                                                    status_kind(&self.state.rows[idx]),
                                                    &text,
                                                );
                                                return;
                                            }
                                            // Virtualized rows have a fixed height
                                            // (30.0): a cell whose text wraps would
                                            // overflow its row, so every cell is
                                            // truncated to one line with "...".
                                            // `Label` shows the full text as a
                                            // tooltip on hover, but only when it was
                                            // actually elided (`show_tooltip_when_elided`
                                            // is on by default).
                                            // Machine-readable values (IP, RTT,
                                            // ports, MAC, banner) use a monospace
                                            // font (T9.4b-A).
                                            let mut rich = egui::RichText::new(text).color(color);
                                            if matches!(
                                                col,
                                                Column::Ip
                                                    | Column::Rtt
                                                    | Column::Ports
                                                    | Column::Mac
                                                    | Column::Banner
                                            ) {
                                                rich = rich.monospace();
                                            }
                                            ui.add(egui::Label::new(rich).truncate());
                                        });
                                    }
                                });
                            });
                    });
            });
        if let Some(col) = sort_click {
            self.state.toggle_sort(col);
        }
        // T9.7-C3b: apply the widths measured from the table body. The
        // settings file is written elsewhere (on exit and in the other
        // existing save points), not here.
        for (col, w) in measured_widths {
            match column_width_action(col, w) {
                ColumnWidthAction::Save(x) => self.state.set_column_width(col, x),
                ColumnWidthAction::Clear => self.state.clear_column_width(col),
                ColumnWidthAction::Ignore => {}
            }
        }
    }

    /// Pannello inferiore: conteggio "Mostrati X di Y" e messaggio di stato,
    /// preceduto da un pallino colorato secondo la gravita (T9.3b).
    fn show_bottom_panel(&mut self, ui: &mut egui::Ui) {
        let shown = self.state.view().len();
        let total = self.state.rows.len();
        // Palette for the severity colors (T9.2b/T9.3b), not fixed colors.
        let p = theme::palette(ui.visuals().dark_mode);
        let severity = self.state.status_severity;
        let dot_color = severity_color(&p, severity);
        // Text color: Info = muted, Warning/Error = severity color (T9.3b).
        let text_color = match severity {
            StatusSeverity::Info => p.muted,
            _ => dot_color,
        };
        ui.horizontal(|ui| {
            ui.label(i18n::tr_args(
                "gui_status_shown",
                &[("shown", &shown.to_string()), ("total", &total.to_string())],
            ));
            ui.separator();
            let msg = &self.state.status_message;
            if msg.is_empty() {
                ui.label("");
            } else {
                // The bottom panel grows with its content: a long status
                // message (errors, warnings) would wrap and push the table
                // up, so it is truncated to one line with "...". egui shows
                // the full text as a tooltip on hover, only when elided
                // (`show_tooltip_when_elided` is on by default), so no
                // explicit `on_hover_text` is needed here (T9.9-D).
                // An 8 pt dot in the severity color comes first (T9.3b);
                // the horizontal layout centers it with the text.
                let (dot_rect, _) =
                    ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                ui.painter()
                    .circle_filled(dot_rect.center(), 4.0, dot_color);
                ui.add(egui::Label::new(egui::RichText::new(msg).color(text_color)).truncate());
            }
        });
    }

    /// Menu bar: "File > Export..." (T9.5-E: enabled only when the scan
    /// has finished and there are rows) and "Tools > Preferences...".
    fn show_menu_bar(&mut self, ui: &mut egui::Ui) {
        // In egui 0.38 `egui::menu::bar` e stato sostituito da `MenuBar`.
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button(i18n::tr("gui_menu_file"), |ui| {
                let has_rows = !self.state.rows.is_empty();
                if ui
                    .add_enabled(
                        export_enabled(self.state.phase, has_rows),
                        egui::Button::new(i18n::tr("gui_menu_export")),
                    )
                    .on_disabled_hover_text(i18n::tr("gui_menu_export_disabled_hint"))
                    .clicked()
                {
                    self.export_open = true;
                    ui.close();
                }
            });
            ui.menu_button(i18n::tr("gui_menu_tools"), |ui| {
                if ui.button(i18n::tr("gui_menu_prefs")).clicked() {
                    // La bozza riparte dalle preferenze applicate: le modifiche
                    // non applicate di una sessione precedente si perdono.
                    self.prefs_draft = self.prefs.clone();
                    self.prefs_error.clear();
                    self.prefs_open = true;
                    ui.close();
                }
            });
        });
    }

    /// "Export..." modal dialog (T9.5-D1): file path, format and the
    /// Save/Cancel buttons. Shown with `egui::Modal` instead of
    /// `egui::Window`: the backdrop dims the main window and blocks its
    /// clicks and keyboard input while the dialog is open, and the modal
    /// is always centered. Esc and a click on the backdrop close the
    /// dialog without exporting; "Save" closes only when the export
    /// succeeds; "Cancel" closes without exporting. The export logic
    /// (`browse_export`, `do_export`, `set_export_format`) is unchanged.
    fn show_export_window(&mut self, ctx: &egui::Context) {
        if !self.export_open {
            return;
        }
        // Close requests go through a single flag, set inside the content
        // closure and checked after `show` returns.
        let mut close_requested = false;
        // Fixed id (not derived from the title): changing language does not
        // reset the modal (T7.6). `Id::unique` is the non-deprecated
        // equivalent of `Id::new` in egui 0.38 (stable id, fixed seeds).
        let response = egui::Modal::new(egui::Id::unique("export_modal")).show(ctx, |ui| {
            ui.heading(i18n::tr("gui_export_title"));
            ui.separator();
            // T9.5-C: two-column grid (label, control) so the path
            // field and the format ComboBox start at the same x.
            egui::Grid::new("export_grid")
                .num_columns(2)
                .spacing([12.0, 10.0])
                .show(ui, |ui| {
                    ui.label(i18n::tr("gui_export_path"));
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.export_path)
                                .desired_width(320.0)
                                .min_size(egui::vec2(320.0, 28.0)),
                        );
                        if ui.button(i18n::tr("gui_export_browse")).clicked() {
                            self.browse_export();
                        }
                    });
                    ui.end_row();
                    ui.label(i18n::tr("gui_export_format"));
                    // Le etichette dei formati (CSV, JSON, TXT) non si
                    // traducono: sono nomi di formato (T7.6).
                    egui::ComboBox::from_id_salt("export_format")
                        .selected_text(export_format_name(self.export_format))
                        .width(160.0)
                        .show_ui(ui, |ui| {
                            for format in [ExportFormat::Csv, ExportFormat::Json, ExportFormat::Txt]
                            {
                                let selected = self.export_format == format;
                                if ui
                                    .selectable_label(selected, export_format_name(format))
                                    .clicked()
                                {
                                    self.set_export_format(format);
                                }
                            }
                        });
                    ui.end_row();
                });
            // T9.5-A: 8 pt above the button row; "Salva" is the primary
            // button. The click logic is unchanged.
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if widgets::primary_button(ui, &i18n::tr("gui_export_save"), true).clicked()
                    && self.do_export()
                {
                    close_requested = true;
                }
                // T9.5-D1: "Cancel" closes the modal without exporting.
                if widgets::secondary_button(ui, &i18n::tr("gui_export_cancel"), true).clicked() {
                    close_requested = true;
                }
            });
        });
        // T9.5-D1: Esc and a click on the backdrop close without exporting.
        if response.should_close() {
            close_requested = true;
        }
        self.export_open = !close_requested;
    }

    /// Cambia il formato di export della finestra "Esporta...": se il formato
    /// cambia davvero, adegua anche `export_path` sostituendo l'estensione
    /// del file (vedi `path_with_format_extension`).
    fn set_export_format(&mut self, format: ExportFormat) {
        if self.export_format != format {
            self.export_format = format;
            self.export_path = path_with_format_extension(&self.export_path, format);
        }
    }

    /// Apre il dialog di sistema per salvare il file (pulsante "Sfoglia..."):
    /// il punto di partenza viene da `export_path` (vedi `dialog_start`) e il
    /// filtro usa l'estensione del formato scelto. Se l'utente conferma, il
    /// percorso scelto viene scritto in `export_path` con l'estensione del
    /// formato (vedi `path_with_format_extension`); se annulla, non cambia
    /// nulla. La chiamata sincrona gira nel thread della UI: la
    /// documentazione di rfd indica che il dialog puo girare in qualsiasi
    /// thread di un'app con finestra e consiglia il thread principale, che e
    /// proprio il nostro caso.
    fn browse_export(&mut self) {
        let (dir, name) = dialog_start(&self.export_path, self.export_format);
        let mut dialog = rfd::FileDialog::new()
            .set_title(i18n::tr("gui_export_dialog_title"))
            .set_file_name(&name)
            .add_filter(
                export_format_name(self.export_format),
                &[export_extension(self.export_format)],
            );
        if let Some(dir) = dir {
            dialog = dialog.set_directory(dir);
        }
        if let Some(path) = dialog.save_file() {
            self.export_path =
                path_with_format_extension(&path.to_string_lossy(), self.export_format);
        }
    }

    /// T9.9-B2: opens the system file dialog for the ARP table file
    /// ("Browse" button in the Scanning tab). The initial directory is
    /// the folder of the file already in the text field, when the text
    /// is not empty and that folder exists. If the user picks a file,
    /// its path (lossy) is written to `prefs_draft.arp_file_text`;
    /// cancelling changes nothing. The synchronous call runs on the UI
    /// thread, like `browse_export` (the rfd docs recommend the main
    /// thread of a windowed app).
    fn browse_arp_file(&mut self) {
        let mut dialog = rfd::FileDialog::new().set_title(i18n::tr("gui_prefs_arp_file"));
        let trimmed = self.prefs_draft.arp_file_text.trim();
        if !trimmed.is_empty() {
            if let Some(dir) = Path::new(trimmed).parent() {
                if dir.is_dir() {
                    dialog = dialog.set_directory(dir);
                }
            }
        }
        if let Some(path) = dialog.pick_file() {
            self.prefs_draft.arp_file_text = path.to_string_lossy().into_owned();
        }
    }

    /// Esegue l'export su TUTTE le righe (non solo le visibili), ordinate
    /// per IP. Scrive l'esito in `state.status_message` e restituisce true
    /// se il file e stato scritto (la finestra si chiude solo cosi).
    fn do_export(&mut self) -> bool {
        let path = self.export_path.trim().to_string();
        if path.is_empty() {
            // Gravita Error (T9.3b).
            self.state
                .set_status(StatusSeverity::Error, i18n::tr("gui_export_empty_path"));
            return false;
        }
        let format = self.export_format;
        let mut rows = self.state.rows.clone();
        sort_rows_by_ip(&mut rows);
        match write_export(&rows, format, Path::new(&path)) {
            Ok(()) => {
                // A successful export is informational (T9.3b).
                self.state.set_status(
                    StatusSeverity::Info,
                    i18n::tr_args(
                        "gui_export_success",
                        &[("count", &rows.len().to_string()), ("path", &path)],
                    ),
                );
                true
            }
            Err(e) => {
                // Errore del core tradotto (T7.3/T7.6); per gli errori di
                // sistema (io::Error) il testo del sistema resta com'e.
                // Gravita Error (T9.3b).
                let detail = match &e {
                    netward_core::CoreError::Io(io_err) => io_err.to_string(),
                    other => i18n::describe_error(other),
                };
                self.state.set_status(
                    StatusSeverity::Error,
                    i18n::tr_args("gui_export_failed", &[("detail", &detail)]),
                );
                false
            }
        }
    }

    /// "Preferences..." modal dialog (T9.5-D2): editable draft with
    /// Apply/Cancel. Shown with `egui::Modal` instead of `egui::Window`
    /// (same schema as the Export dialog, T9.5-D1): the backdrop dims
    /// the main window and blocks its input, and the modal is always
    /// centered. All texts are translated (T7.7) and the modal has a
    /// fixed id (not derived from the title): changing language does not
    /// reset it. If `Preferences::to_config` fails, the error (translated
    /// in the current language) stays visible inside the modal, which
    /// does not close. Applied preferences take effect from the next
    /// scan (the running one is not touched).
    ///
    /// T9.2a: the window has two tabs selected by an always-visible
    /// selector at the top: "Application" (for now only the language,
    /// later the theme and other app preferences) and "Scanning" (all
    /// the scan fields). Apply/Cancel and the error message stay below
    /// the tabs and apply to both. The behavior is unchanged: the
    /// language is applied and saved immediately (as before, even if
    /// Cancel is pressed later); the scanning fields work on
    /// `prefs_draft` and apply only with Apply. The chosen tab is
    /// remembered for the session only (never saved to disk). A failed
    /// validation switches to the "Scanning" tab so the error stays
    /// visible next to the fields that caused it.
    ///
    /// T9.5-D2: Esc behaves like Cancel (same `prefs_error` cleanup),
    /// but a click on the backdrop does NOT close the modal (the draft
    /// must not be lost), so `should_close()` is not used. With a
    /// dropdown open, Esc closes the dropdown first, not the modal
    /// (see `prefs_escape_closes`).
    fn show_prefs_window(&mut self, ctx: &egui::Context) {
        if !self.prefs_open {
            return;
        }
        // Close requests go through a single flag, set inside the content
        // closure and checked after `show` returns.
        let mut close_requested = false;
        // Fixed id (not derived from the title): changing language does not
        // reset the modal (T7.7). `Id::unique` is the non-deprecated
        // equivalent of `Id::new` in egui 0.38 (stable id, fixed seeds).
        let response = egui::Modal::new(egui::Id::unique("prefs_modal")).show(ctx, |ui| {
            ui.heading(i18n::tr("gui_prefs_title"));
            ui.separator();
            // T9.2a: tab selector, always visible at the top.
            ui.horizontal(|ui| {
                // T9.5-G: "Scanning" first (default tab), "Application" second.
                ui.selectable_value(
                    &mut self.prefs_tab,
                    PrefsTab::Scanning,
                    i18n::tr("gui_prefs_tab_scan"),
                );
                ui.selectable_value(
                    &mut self.prefs_tab,
                    PrefsTab::Application,
                    i18n::tr("gui_prefs_tab_app"),
                );
            });
            ui.separator();
            // T9.5-D3: the tab content goes in a scroll area with a fixed
            // height and minimum width, so the window keeps the same
            // dimensions whichever tab is selected. `auto_shrink([false,
            // false])` makes the shorter "Application" tab fill the same
            // height (empty below); on a short app window the content
            // scrolls instead of shrinking the window. T9.5-D3c: the height
            // is the window height minus the fixed modal chrome and the
            // border margin (see `prefs_content_height`).
            let content_height = prefs_content_height(ctx.content_rect().height());
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .max_height(content_height)
                .show(ui, |ui| {
                    ui.set_min_width(PREFS_CONTENT_WIDTH);
                    match self.prefs_tab {
                        // T9.2a: "Application" tab, for now only the language
                        // selector (T7.5): applied immediately. Fixed id (not
                        // derived from the text): changing language does not
                        // change the widget identity.
                        PrefsTab::Application => {
                            let items = language_items();
                            let selected = language_selected_label(&self.language);
                            // T9.2b: theme selector, applied and saved
                            // immediately (like the language; Cancel does
                            // not undo it). Fixed id: changing language
                            // does not change the widget identity.
                            let theme_items = theme_items();
                            let theme_selected = theme_selected_label(self.theme);
                            // T9.5-C: two-column grid (label, control) so the
                            // two ComboBoxes start at the same x. Same width
                            // (160 pt) for both selectors.
                            egui::Grid::new("prefs_app_grid")
                                .num_columns(2)
                                .spacing([12.0, 10.0])
                                .show(ui, |ui| {
                                    ui.label(i18n::tr("gui_prefs_language"));
                                    egui::ComboBox::from_id_salt("prefs_language")
                                        .selected_text(selected)
                                        .width(160.0)
                                        .show_ui(ui, |ui| {
                                            for (code, label) in &items {
                                                if ui
                                                    .selectable_label(*code == self.language, label)
                                                    .clicked()
                                                {
                                                    self.set_language(code);
                                                }
                                            }
                                        });
                                    ui.end_row();
                                    ui.label(i18n::tr("gui_prefs_theme"));
                                    egui::ComboBox::from_id_salt("prefs_theme")
                                        .selected_text(theme_selected)
                                        .width(160.0)
                                        .show_ui(ui, |ui| {
                                            for (choice, label) in &theme_items {
                                                if ui
                                                    .selectable_label(self.theme == *choice, label)
                                                    .clicked()
                                                {
                                                    self.set_theme(ctx, *choice);
                                                }
                                            }
                                        });
                                    ui.end_row();
                                });
                        }
                        // T9.2a: "Scanning" tab, all the scan fields in a
                        // two-column grid (label, control) with generous
                        // spacing. T9.5-B: the "Host detection" section header
                        // splits the fields into two grids (see below).
                        PrefsTab::Scanning => {
                            // T9.5-B: palette read before the grid closures
                            // borrow `ui` (as in `show_table`).
                            let palette = theme::palette(ui.visuals().dark_mode);
                            // T9.5-B2: basic scan fields. The numeric fields all
                            // share the same size (120x28); the text field is
                            // 400 pt wide so the default value is not cut off.
                            // Both grids use min_col_width 210 so their control
                            // columns start at the same x (grid B below).
                            egui::Grid::new("prefs_scan_grid")
                                .num_columns(2)
                                .min_col_width(210.0)
                                .spacing([12.0, 10.0])
                                .show(ui, |ui| {
                                    ui.label(i18n::tr("gui_prefs_timeout"));
                                    ui.add_sized(
                                        [120.0, 28.0],
                                        egui::DragValue::new(&mut self.prefs_draft.timeout_ms)
                                            .range(1..=600_000),
                                    );
                                    ui.end_row();
                                    ui.label(i18n::tr("gui_prefs_threads"));
                                    ui.add_sized(
                                        [120.0, 28.0],
                                        egui::DragValue::new(&mut self.prefs_draft.threads)
                                            .range(MIN_THREADS..=MAX_THREADS),
                                    );
                                    ui.end_row();
                                    ui.label(i18n::tr("gui_prefs_ports"));
                                    // T9.2a: wide enough and not truncated
                                    // (the English label is longer). T9.5-B2:
                                    // 400 pt wide so the default port list
                                    // (about 380 pt) is not cut off.
                                    ui.add(
                                        egui::TextEdit::singleline(
                                            &mut self.prefs_draft.ports_text,
                                        )
                                        .desired_width(400.0)
                                        .min_size(egui::vec2(400.0, 28.0)),
                                    );
                                    ui.end_row();
                                });
                            // T9.5-B: "Host detection" section header. It cannot
                            // live inside the grid: `Ui::add_space` panics in a
                            // grid (egui debug_assert) and a separator inside the
                            // grid stays in the first column, drawn vertically
                            // (the grid lays its cells out horizontally). So the
                            // header sits between the two grids: 8 pt above the
                            // title, the title (small, uppercase, muted) and a
                            // full-width separator below it.
                            ui.add_space(8.0);
                            ui.label(
                                egui::RichText::new(
                                    i18n::tr("gui_prefs_detection_section").to_uppercase(),
                                )
                                .small()
                                .color(palette.muted),
                            );
                            ui.separator();
                            // T9.5-B2: the TCP probe checkbox sits outside the
                            // grids (its own full-width row), so the first column
                            // of both grids holds only short labels and the two
                            // control columns start at the same x.
                            ui.add_space(6.0);
                            ui.checkbox(
                                &mut self.prefs_draft.tcp_probe,
                                i18n::tr("gui_prefs_tcp_probe"),
                            )
                            .on_hover_text(i18n::tr("gui_prefs_tcp_probe_hint"));
                            ui.add_space(6.0);
                            // T9.5-B: host detection fields (T6.7c): probe ports,
                            // extra retries and the retry timeout. Same two-column
                            // grid and column widths as grid A above.
                            egui::Grid::new("prefs_scan_grid_detection")
                                .num_columns(2)
                                .min_col_width(210.0)
                                .spacing([12.0, 10.0])
                                .show(ui, |ui| {
                                    ui.label(i18n::tr("gui_prefs_probe_ports"));
                                    ui.add_enabled(
                                        self.prefs_draft.tcp_probe,
                                        egui::TextEdit::singleline(
                                            &mut self.prefs_draft.probe_ports_text,
                                        )
                                        .desired_width(400.0)
                                        .min_size(egui::vec2(400.0, 28.0)),
                                    )
                                    .on_hover_text(i18n::tr("gui_prefs_probe_ports_hint"));
                                    ui.end_row();
                                    ui.label(i18n::tr("gui_prefs_retries"));
                                    ui.add_sized(
                                        [120.0, 28.0],
                                        egui::DragValue::new(&mut self.prefs_draft.retries)
                                            .range(MIN_RETRIES..=MAX_RETRIES),
                                    )
                                    .on_hover_text(i18n::tr("gui_prefs_retries_hint"));
                                    ui.end_row();
                                    ui.label(i18n::tr("gui_prefs_retry_timeout"));
                                    ui.add_sized(
                                        [120.0, 28.0],
                                        egui::DragValue::new(
                                            &mut self.prefs_draft.retry_timeout_ms,
                                        )
                                        .range(MIN_RETRY_TIMEOUT_MS..=MAX_RETRY_TIMEOUT_MS),
                                    )
                                    .on_hover_text(i18n::tr("gui_prefs_retry_timeout_hint"));
                                    ui.end_row();
                                });
                            // T9.5-B2: the ARP checkbox sits outside the grids
                            // (its own full-width row), like the TCP probe above.
                            ui.add_space(6.0);
                            ui.checkbox(
                                &mut self.prefs_draft.arp_detect,
                                i18n::tr("gui_prefs_arp_detect"),
                            )
                            .on_hover_text(i18n::tr("gui_prefs_arp_detect_hint"));
                            // T9.9-B2: ARP table file row, right below the
                            // ARP checkbox. Same grid style as the two grids
                            // above (min_col_width 210, spacing [12, 10]) with
                            // a unique id. The row fits inside
                            // PREFS_CONTENT_WIDTH: 210 + 12 + 290 (text field)
                            // + the Browse button.
                            ui.add_space(6.0);
                            egui::Grid::new(egui::Id::unique("prefs_scan_grid_arp_file"))
                                .num_columns(2)
                                .min_col_width(210.0)
                                .spacing([12.0, 10.0])
                                .show(ui, |ui| {
                                    ui.label(i18n::tr("gui_prefs_arp_file"))
                                        .on_hover_text(i18n::tr("gui_prefs_arp_file_hint"));
                                    ui.horizontal(|ui| {
                                        ui.add_sized(
                                            [290.0, 28.0],
                                            egui::TextEdit::singleline(
                                                &mut self.prefs_draft.arp_file_text,
                                            ),
                                        )
                                        .on_hover_text(i18n::tr("gui_prefs_arp_file_hint"));
                                        if widgets::secondary_button(
                                            ui,
                                            &i18n::tr("gui_prefs_arp_file_browse"),
                                            true,
                                        )
                                        .clicked()
                                        {
                                            self.browse_arp_file();
                                        }
                                    });
                                    ui.end_row();
                                });
                        }
                    }
                });
            // Error and Apply/Cancel below the tabs: they apply to
            // both tabs (T9.2a).
            // T9.5-D3b: the error space is ALWAYS reserved (a fixed number
            // of Body-text lines, `PREFS_ERROR_SLOT_LINES`), so the modal
            // height never changes when Apply fails. The error text wraps
            // inside the slot and uses the palette error color (T9.2b);
            // with no error the slot stays empty.
            let error_slot_height =
                ui.text_style_height(&egui::TextStyle::Body) * PREFS_ERROR_SLOT_LINES as f32;
            ui.scope(|ui| {
                ui.set_min_height(error_slot_height);
                if !self.prefs_error.is_empty() {
                    let error_color = theme::palette(ui.visuals().dark_mode).error;
                    ui.add(
                        egui::Label::new(egui::RichText::new(&self.prefs_error).color(error_color))
                            .wrap(),
                    );
                }
            });
            // T9.5-A: 8 pt above the button row; "Applica" is the
            // primary button, "Annulla" the secondary one. The click
            // logic is unchanged.
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if widgets::primary_button(ui, &i18n::tr("gui_prefs_apply"), true).clicked() {
                    // T9.9-B2: full draft validation (config conversion plus
                    // the ARP table file check); the error goes in the same
                    // reserved slot as before.
                    match validate_prefs_draft(&self.prefs_draft) {
                        Ok(_) => {
                            self.prefs = self.prefs_draft.clone();
                            self.prefs_error.clear();
                            self.save_settings();
                            self.prefs_tab = tab_after_apply(self.prefs_tab, true);
                            close_requested = true;
                        }
                        Err(e) => {
                            self.prefs_error = e;
                            // T9.2a: validation errors come from the
                            // scanning fields, so switch to that tab
                            // to keep the error visible.
                            self.prefs_tab = tab_after_apply(self.prefs_tab, false);
                        }
                    }
                }
                if widgets::secondary_button(ui, &i18n::tr("gui_prefs_cancel"), true).clicked() {
                    self.prefs_error.clear();
                    close_requested = true;
                }
            });
        });
        // T9.5-D2: Esc behaves like Cancel (same `prefs_error` cleanup),
        // but a click on the backdrop does NOT close the modal (the draft
        // must not be lost), so `should_close()` is not used. With a
        // dropdown open, Esc closes the dropdown first (`any_popup_open`).
        let escape_pressed = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        if prefs_escape_closes(
            response.is_top_modal,
            response.any_popup_open,
            escape_pressed,
        ) {
            self.prefs_error.clear();
            close_requested = true;
        }
        self.prefs_open = !close_requested;
    }
}

impl eframe::App for App {
    /// Logica senza UI: applica gli eventi pendenti del worker, traccia e
    /// salva lo stato della finestra (T9.6) e richiede un ridisegno durante
    /// una scansione. In eframe 0.38 `update` e stato diviso in `logic`
    /// (qui) e `ui` (disegno, sotto).
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_events();
        // Window state tracking and saving (T9.6).
        self.track_window_state(ctx);
        self.fit_window_to_monitor(ctx);
        self.maybe_save_window_state(ctx);
        if matches!(self.state.phase, ScanPhase::Running | ScanPhase::Stopping) {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    /// Disegno: pannelli e finestre. In egui 0.38 i pannelli si mostrano
    /// dentro il `Ui` radice passato da eframe (non piu con `Context`), e
    /// `TopBottomPanel` e diventato `Panel`.
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::Panel::top("menu_bar").show(ui, |ui| {
            self.show_menu_bar(ui);
        });
        // Top panel frame (T9.3): about 16 pt on the sides, 12 pt above and
        // 8 pt below, shared by the IP bar and the filter row.
        let top_frame = egui::Frame::side_top_panel(ui.style()).inner_margin(egui::Margin {
            left: 16,
            right: 16,
            top: 12,
            bottom: 8,
        });
        egui::Panel::top("top").frame(top_frame).show(ui, |ui| {
            // `start_scan` ha bisogno del Context: lo clono prima di
            // borroware `ui` mutabilmente per gli altri pannelli.
            let ctx = ui.ctx().clone();
            self.show_top_panel(&ctx, ui);
            self.show_filter_bar(ui);
        });
        egui::Panel::bottom("bottom").show(ui, |ui| {
            self.show_bottom_panel(ui);
        });
        // T9.4b-E: outer margin of the central panel (16 pt on the sides,
        // 8 pt above and below), so the table card does not touch the
        // window edges.
        egui::CentralPanel::default()
            .frame(
                egui::Frame::central_panel(ui.style()).inner_margin(egui::Margin {
                    left: 16,
                    right: 16,
                    top: 8,
                    bottom: 8,
                }),
            )
            .show(ui, |ui| {
                self.show_table(ui);
            });
        self.show_export_window(ui.ctx());
        self.show_prefs_window(ui.ctx());
    }

    /// T9.6: saves the window state on exit, even if the debounce has
    /// not expired yet. The signature follows eframe 0.38 with the
    /// `glow` feature (already enabled in Cargo.toml): eframe
    /// re-exports the `glow` crate, so no new dependency is needed.
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.save_settings();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Le intestazioni delle colonne passano da `label()` (T7.5): in
    /// italiano i testi sono quelli precedenti, in inglese sono tradotti.
    #[test]
    fn label_delle_colonne_in_italiano_e_inglese() {
        i18n::with_language("it", || {
            assert_eq!(Column::Ip.label(), "IP");
            assert_eq!(Column::Status.label(), "Stato");
            assert_eq!(Column::Rtt.label(), "RTT");
            assert_eq!(Column::Hostname.label(), "Hostname");
            assert_eq!(Column::Ports.label(), "Porte");
            assert_eq!(Column::Mac.label(), "MAC");
            assert_eq!(Column::Vendor.label(), "Vendor");
            assert_eq!(Column::Banner.label(), "Banner");
        });
        i18n::with_language("en", || {
            assert_eq!(Column::Ip.label(), "IP");
            assert_eq!(Column::Status.label(), "Status");
            assert_eq!(Column::Rtt.label(), "RTT");
            assert_eq!(Column::Hostname.label(), "Hostname");
            assert_eq!(Column::Ports.label(), "Ports");
            assert_eq!(Column::Mac.label(), "MAC");
            assert_eq!(Column::Vendor.label(), "Vendor");
            assert_eq!(Column::Banner.label(), "Banner");
        });
    }

    /// T9.5-E: "Export..." is enabled only with a finished scan and rows
    /// to export; every other phase stays disabled even with rows.
    #[test]
    fn export_enabled_only_when_finished_with_rows() {
        for has_rows in [false, true] {
            assert!(!export_enabled(ScanPhase::Idle, has_rows));
            assert!(!export_enabled(ScanPhase::Running, has_rows));
            assert!(!export_enabled(ScanPhase::Stopping, has_rows));
            assert_eq!(export_enabled(ScanPhase::Finished, has_rows), has_rows);
        }
    }

    /// T9.4b-D: the header title is uppercase and carries the sort arrow
    /// ("IP ▲" for the ascending sorted column, "RTT ▼" for descending)
    /// and no arrow for the other columns or when nothing is sorted.
    #[test]
    fn column_header_title_adds_sort_arrow() {
        i18n::with_language("en", || {
            let asc = Some((Column::Ip, SortDir::Asc));
            let desc = Some((Column::Rtt, SortDir::Desc));
            assert_eq!(column_header_title(Column::Ip, asc), "IP ▲");
            assert_eq!(column_header_title(Column::Rtt, desc), "RTT ▼");
            // The arrow does not leak into the other columns.
            assert_eq!(column_header_title(Column::Status, asc), "STATUS");
            // Nothing sorted: no arrow.
            assert_eq!(column_header_title(Column::Ip, None), "IP");
        });
        // Uppercase applies to the Italian labels too (T9.4b-D).
        i18n::with_language("it", || {
            let asc = Some((Column::Status, SortDir::Asc));
            assert_eq!(column_header_title(Column::Status, asc), "STATO ▲");
        });
    }

    /// T9.4b-D: `is_sorted_column` is true only for the column currently
    /// sorted (used to pick the accent color of the header text).
    #[test]
    fn is_sorted_column_matches_the_sorted_column() {
        let asc = Some((Column::Ip, SortDir::Asc));
        assert!(is_sorted_column(Column::Ip, asc));
        assert!(!is_sorted_column(Column::Rtt, asc));
        let desc = Some((Column::Status, SortDir::Desc));
        assert!(is_sorted_column(Column::Status, desc));
        assert!(!is_sorted_column(Column::Ip, desc));
        // Nothing sorted: no column is sorted.
        assert!(!is_sorted_column(Column::Ip, None));
    }

    /// T9.4b-D: WCAG AA (4.5:1) for the header text colors on the header
    /// background, dark and light themes. If a check fails: report the
    /// numbers, do not change the palette.
    #[test]
    fn header_text_contrast_meets_wcag_aa() {
        for (name, p) in [
            ("dark", theme::Palette::dark()),
            ("light", theme::Palette::light()),
        ] {
            let accent = theme::contrast_ratio(p.accent, p.header);
            let muted = theme::contrast_ratio(p.muted, p.header);
            assert!(accent >= 4.5, "{name}: accent/header = {accent:.2}");
            assert!(muted >= 4.5, "{name}: muted/header = {muted:.2}");
        }
    }

    #[test]
    fn progress_fraction_valori() {
        assert_eq!(progress_fraction(0, 0), 0.0);
        assert_eq!(progress_fraction(1, 4), 0.25);
        assert_eq!(progress_fraction(4, 4), 1.0);
        // Valori fuori intervallo vengono limitati.
        assert_eq!(progress_fraction(5, 4), 1.0);
    }

    /// Con tcp_probe attivo e piu sonde che porte: vince il numero di sonde
    /// (il max tra porte e porte di rilevamento).
    #[test]
    fn effective_concurrency_con_tcp_probe_prende_il_massimo() {
        let config = ScanConfig {
            ports: vec![22, 80, 443],
            tcp_probe: true,
            probe_ports: vec![80, 443, 22, 445, 139],
            ..ScanConfig::default()
        };
        assert_eq!(effective_concurrency(&config), 5);
    }

    /// Con tcp_probe attivo ma piu porte di scansione delle sonde: vince il
    /// numero di porte (verifica che sia davvero un max, non solo le sonde).
    #[test]
    fn effective_concurrency_con_tcp_probe_porte_maggiori_delle_sonde() {
        let config = ScanConfig {
            ports: vec![22, 80, 443, 8080, 9090],
            tcp_probe: true,
            probe_ports: vec![80],
            ..ScanConfig::default()
        };
        assert_eq!(effective_concurrency(&config), 5);
    }

    /// Con tcp_probe disattivato le sonde non contano: si usano solo le
    /// porte di scansione.
    #[test]
    fn effective_concurrency_senza_tcp_probe_usa_solo_le_porte() {
        let config = ScanConfig {
            ports: vec![22, 80, 443],
            tcp_probe: false,
            probe_ports: vec![80, 443, 22, 445, 139],
            ..ScanConfig::default()
        };
        assert_eq!(effective_concurrency(&config), 3);
    }

    #[test]
    fn columns_signature_descrive_le_colonne_visibili() {
        assert_eq!(
            columns_signature(&[Column::Ip, Column::Status, Column::Ports]),
            "Ip,Stato,Porte"
        );
        assert_eq!(columns_signature(&[]), "");
        // Ordine diverso -> firma diversa (larghezze ricordate a parte).
        assert_ne!(
            columns_signature(&[Column::Ip, Column::Ports]),
            columns_signature(&[Column::Ports, Column::Ip])
        );
    }

    /// La firma usa `name()` (identificatore stabile): cambiare lingua non
    /// deve azzerare le larghezze delle colonne ricordate da egui (T7.5).
    #[test]
    fn columns_signature_uguale_in_en_e_it() {
        let cols = [Column::Ip, Column::Status, Column::Ports];
        let it = i18n::with_language("it", || columns_signature(&cols));
        let en = i18n::with_language("en", || columns_signature(&cols));
        assert_eq!(it, en);
        assert_eq!(it, "Ip,Stato,Porte");
    }

    /// Il selettore della lingua (T7.5): "auto" in cima con l'etichetta
    /// tradotta, poi le lingue del registro col proprio nome.
    #[test]
    fn language_items_auto_in_cima_e_lingue_del_registro() {
        i18n::with_language("it", || {
            let items = language_items();
            assert_eq!(items[0], ("auto".to_string(), "Automatica".to_string()));
            // Le lingue del registro ci sono tutte, col nome proprio.
            for (code, name) in i18n::languages() {
                assert!(items.contains(&(code.to_string(), name.to_string())));
            }
        });
        i18n::with_language("en", || {
            let items = language_items();
            assert_eq!(items[0], ("auto".to_string(), "Automatic".to_string()));
            assert!(items.contains(&("it".to_string(), "Italiano".to_string())));
        });
    }

    /// L'etichetta selezionata segue l'impostazione corrente; un valore
    /// sconosciuto viene mostrato grezzo (la validazione e al momento
    /// dell'uso, T7.5).
    #[test]
    fn language_selected_label_conosce_auto_e_codici_e_mostra_il_grezzo() {
        i18n::with_language("it", || {
            assert_eq!(language_selected_label("auto"), "Automatica");
            assert_eq!(language_selected_label("it"), "Italiano");
            assert_eq!(language_selected_label("en"), "English");
            // Valore sconosciuto: mostrato com'e (nessun panic).
            assert_eq!(language_selected_label("xx"), "xx");
        });
    }

    /// T9.2b: the theme selector entries and labels follow the language.
    #[test]
    fn theme_items_labels_follow_the_language() {
        i18n::with_language("it", || {
            let items = theme_items();
            assert_eq!(items.len(), 3);
            assert_eq!(items[0], (ThemeChoice::Auto, "Automatico".to_string()));
            assert_eq!(items[1], (ThemeChoice::Dark, "Scuro".to_string()));
            assert_eq!(items[2], (ThemeChoice::Light, "Chiaro".to_string()));
            assert_eq!(theme_selected_label(ThemeChoice::Dark), "Scuro");
        });
        i18n::with_language("en", || {
            assert_eq!(theme_selected_label(ThemeChoice::Auto), "Automatic");
            assert_eq!(theme_selected_label(ThemeChoice::Light), "Light");
        });
    }

    /// T9.5-G: the default Preferences tab is "Scanning" (first tab).
    #[test]
    fn default_prefs_tab_is_scanning() {
        assert_eq!(PrefsTab::default(), PrefsTab::Scanning);
    }

    /// T9.2a: a failed validation switches the window to the "Scanning"
    /// tab (from any starting tab), while valid input keeps the current
    /// tab.
    #[test]
    fn tab_after_apply_switches_to_scanning_on_validation_error() {
        // Validation error: always the "Scanning" tab.
        assert_eq!(
            tab_after_apply(PrefsTab::Application, false),
            PrefsTab::Scanning
        );
        assert_eq!(
            tab_after_apply(PrefsTab::Scanning, false),
            PrefsTab::Scanning
        );
        // Valid input: the current tab is kept.
        assert_eq!(
            tab_after_apply(PrefsTab::Application, true),
            PrefsTab::Application
        );
        assert_eq!(
            tab_after_apply(PrefsTab::Scanning, true),
            PrefsTab::Scanning
        );
    }

    /// T9.5-D2: Esc closes the Preferences modal only for the
    /// combination (top modal, no popup open, Esc pressed); every other
    /// combination of the three flags keeps the modal open. All 8
    /// combinations are checked explicitly.
    #[test]
    fn prefs_escape_closes_only_when_top_modal_no_popup_and_escape_pressed() {
        // (is_top_modal, any_popup_open, escape_pressed) -> expected.
        let cases = [
            (false, false, false, false),
            (false, false, true, false),
            (false, true, false, false),
            (false, true, true, false),
            (true, false, false, false),
            (true, false, true, true),
            (true, true, false, false),
            (true, true, true, false),
        ];
        for (is_top_modal, any_popup_open, escape_pressed, expected) in cases {
            assert_eq!(
                prefs_escape_closes(is_top_modal, any_popup_open, escape_pressed),
                expected,
                "is_top_modal={is_top_modal}, any_popup_open={any_popup_open}, escape_pressed={escape_pressed}"
            );
        }
    }

    /// T9.5-D3c: the tab content height is the window height minus the
    /// fixed modal chrome (`PREFS_FIXED_HEIGHT`) and the border margin
    /// (`PREFS_WINDOW_MARGIN`), capped at `PREFS_CONTENT_HEIGHT` and
    /// floored at `PREFS_MIN_CONTENT_HEIGHT`. The expected values are
    /// written with the constants (not hand-computed numbers) so the test
    /// stays valid if the constants change.
    #[test]
    fn prefs_content_height_fits_window_minus_fixed_chrome() {
        // Very tall window: the content is the fixed natural height.
        assert_eq!(prefs_content_height(2000.0), PREFS_CONTENT_HEIGHT);
        // 640 pt: if the window minus chrome and margin still fits the
        // natural height, the content is the natural height; otherwise it
        // is the reduced value (never below the minimum).
        let reduced_640 = 640.0 - PREFS_FIXED_HEIGHT - PREFS_WINDOW_MARGIN;
        let expected_640 = if reduced_640 >= PREFS_CONTENT_HEIGHT {
            PREFS_CONTENT_HEIGHT
        } else {
            reduced_640.max(PREFS_MIN_CONTENT_HEIGHT)
        };
        assert_eq!(prefs_content_height(640.0), expected_640);
        // 510 pt: the content is the window minus chrome and margin (with
        // the current constants it is between the minimum and the natural
        // height, so neither cap nor floor applies).
        assert_eq!(
            prefs_content_height(510.0),
            510.0 - PREFS_FIXED_HEIGHT - PREFS_WINDOW_MARGIN
        );
        // 300 pt: the window is too short, the content stays at the minimum.
        assert_eq!(prefs_content_height(300.0), PREFS_MIN_CONTENT_HEIGHT);
    }

    /// T9.9-B3: the default window height must be at least the natural
    /// height of the Preferences "Scan" tab (content, fixed modal chrome
    /// and border margin), so the tab fits without a scrollbar at the
    /// default window size. If the Scan tab grows, raise
    /// `DEFAULT_WINDOW_HEIGHT` in settings.rs accordingly.
    #[test]
    fn default_window_height_fits_prefs_scan_tab() {
        let needed = PREFS_CONTENT_HEIGHT + PREFS_FIXED_HEIGHT + PREFS_WINDOW_MARGIN;
        assert!(
            settings::DEFAULT_WINDOW_HEIGHT >= needed,
            "DEFAULT_WINDOW_HEIGHT ({}) is below the natural height of the \
             Preferences Scan tab ({needed} = PREFS_CONTENT_HEIGHT + \
             PREFS_FIXED_HEIGHT + PREFS_WINDOW_MARGIN): raise the default \
             window height if the Scan tab grows",
            settings::DEFAULT_WINDOW_HEIGHT
        );
    }

    /// T9.9-B2: unique temp path for the ARP file draft validation tests
    /// (pid plus a counter, like the other tests in this crate).
    fn unique_arp_draft_path(tag: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "netward_app_arp_{tag}_{}_{}",
            std::process::id(),
            n
        ))
    }

    /// T9.9-B2: default preferences pass the full draft validation.
    #[test]
    fn validate_prefs_draft_default_is_ok() {
        let p = Preferences::default();
        assert!(validate_prefs_draft(&p).is_ok());
    }

    /// T9.9-B2: invalid ports fail the draft validation (the config
    /// conversion error comes first).
    #[test]
    fn validate_prefs_draft_invalid_ports_is_err() {
        let p = Preferences {
            ports_text: "abc".to_string(),
            ..Preferences::default()
        };
        assert!(validate_prefs_draft(&p).is_err());
    }

    /// T9.9-B2: a missing ARP file fails with the path in the message
    /// (the path is in the temp folder and is never created).
    #[test]
    fn validate_prefs_draft_missing_arp_file_is_err_with_path() {
        let path = unique_arp_draft_path("missing");
        let p = Preferences {
            arp_file_text: path.to_string_lossy().into_owned(),
            ..Preferences::default()
        };
        let err = validate_prefs_draft(&p).expect_err("expected error");
        assert!(
            err.contains(&path.to_string_lossy().to_string()),
            "msg: {err}"
        );
    }

    /// T9.9-B2: an existing ARP file passes the draft validation (the
    /// file is created in the temp folder and removed afterwards).
    #[test]
    fn validate_prefs_draft_existing_arp_file_is_ok() {
        let path = unique_arp_draft_path("ok");
        std::fs::write(&path, b"? (192.0.2.1) at 0:0:0:0:0:1 on en0").expect("test file written");
        let p = Preferences {
            arp_file_text: path.to_string_lossy().into_owned(),
            ..Preferences::default()
        };
        assert!(validate_prefs_draft(&p).is_ok());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn last_column_min_width_per_ciascuna_colonna() {
        // Banner, Vendor, Hostname e Porte hanno un minimo piu ampio; le
        // altre restano a 80.
        assert_eq!(last_column_min_width(Column::Banner), 320.0);
        assert_eq!(last_column_min_width(Column::Vendor), 160.0);
        assert_eq!(last_column_min_width(Column::Hostname), 160.0);
        assert_eq!(last_column_min_width(Column::Ports), 120.0);
        assert_eq!(last_column_min_width(Column::Ip), 80.0);
        assert_eq!(last_column_min_width(Column::Status), 80.0);
        assert_eq!(last_column_min_width(Column::Rtt), 80.0);
        assert_eq!(last_column_min_width(Column::Mac), 80.0);
    }

    #[test]
    fn column_def_ultima_colonna_remainder_altre_larghezze_fisse() {
        // L'ultima colonna visibile usa remainder con un minimo dipendente
        // dalla colonna (vedi last_column_min_width).
        assert_eq!(
            column_def(Column::Vendor, true, None),
            TableColumn::remainder().at_least(160.0)
        );
        assert_eq!(
            column_def(Column::Banner, true, None),
            TableColumn::remainder().at_least(320.0)
        );
        assert_eq!(
            column_def(Column::Ports, true, None),
            TableColumn::remainder().at_least(120.0)
        );
        // Ip, Stato, RTT e MAC come ultima colonna: minimo 80.
        let remainder_80 = TableColumn::remainder().at_least(80.0);
        assert_eq!(column_def(Column::Ip, true, None), remainder_80);
        assert_eq!(column_def(Column::Status, true, None), remainder_80);
        assert_eq!(column_def(Column::Rtt, true, None), remainder_80);
        assert_eq!(column_def(Column::Mac, true, None), remainder_80);
        // Porte, quando non e l'ultima, ha larghezza fissa 120 (minimo 60).
        assert_eq!(
            column_def(Column::Ports, false, None),
            TableColumn::initial(120.0).at_least(60.0)
        );
        // Le altre colonne mantengono la larghezza iniziale fissa.
        assert_eq!(
            column_def(Column::Ip, false, None),
            TableColumn::initial(130.0).at_least(60.0)
        );
        // Status, when not last: the pill (T9.4b-C) needs more room, so
        // initial width 96 with a minimum of 80.
        assert_eq!(
            column_def(Column::Status, false, None),
            TableColumn::initial(96.0).at_least(80.0)
        );
        assert_eq!(
            column_def(Column::Hostname, false, None),
            TableColumn::initial(220.0).at_least(80.0)
        );
        // Banner non ultima e un ramo difensivo (Banner e sempre ultima
        // quando visibile): resta una larghezza fissa.
        assert_eq!(
            column_def(Column::Banner, false, None),
            TableColumn::initial(180.0).at_least(80.0)
        );
    }

    /// T9.7-B: `column_min_width` returns the same `at_least` values
    /// `column_def` used before saved widths were introduced.
    #[test]
    fn column_min_width_per_column() {
        assert_eq!(column_min_width(Column::Ip), 60.0);
        assert_eq!(column_min_width(Column::Status), 80.0);
        assert_eq!(column_min_width(Column::Rtt), 50.0);
        assert_eq!(column_min_width(Column::Hostname), 80.0);
        assert_eq!(column_min_width(Column::Ports), 60.0);
        assert_eq!(column_min_width(Column::Mac), 80.0);
        assert_eq!(column_min_width(Column::Vendor), 80.0);
        assert_eq!(column_min_width(Column::Banner), 80.0);
    }

    /// T9.7-B: without a saved width every column keeps the default
    /// initial width used before saved widths existed.
    #[test]
    fn initial_column_width_without_saved_width_uses_defaults() {
        assert_eq!(initial_column_width(Column::Ip, None), 130.0);
        assert_eq!(initial_column_width(Column::Status, None), 96.0);
        assert_eq!(initial_column_width(Column::Rtt, None), 80.0);
        assert_eq!(initial_column_width(Column::Hostname, None), 220.0);
        assert_eq!(initial_column_width(Column::Ports, None), 120.0);
        assert_eq!(initial_column_width(Column::Mac, None), 140.0);
        assert_eq!(initial_column_width(Column::Vendor, None), 180.0);
        assert_eq!(initial_column_width(Column::Banner, None), 180.0);
    }

    /// T9.7-B: a valid saved width (finite, between the column minimum
    /// and 2000.0) is used as the initial width; the boundaries are kept.
    #[test]
    fn initial_column_width_with_valid_saved_width() {
        assert_eq!(initial_column_width(Column::Hostname, Some(200.0)), 200.0);
        // Lower boundary: the column minimum (Ip: 60) is kept.
        assert_eq!(initial_column_width(Column::Ip, Some(60.0)), 60.0);
        // Upper boundary: 2000.0 is kept, just above is not.
        assert_eq!(initial_column_width(Column::Ip, Some(2000.0)), 2000.0);
        assert_eq!(initial_column_width(Column::Ip, Some(2000.01)), 130.0);
    }

    /// T9.7-B: invalid saved widths (below the column minimum, NaN,
    /// infinite, negative, above 2000.0) fall back to the default.
    #[test]
    fn initial_column_width_with_invalid_saved_width_uses_default() {
        // Below the minimum of the column (Ip: 60).
        assert_eq!(initial_column_width(Column::Ip, Some(59.0)), 130.0);
        assert_eq!(initial_column_width(Column::Ip, Some(f32::NAN)), 130.0);
        assert_eq!(initial_column_width(Column::Ip, Some(f32::INFINITY)), 130.0);
        assert_eq!(
            initial_column_width(Column::Ip, Some(f32::NEG_INFINITY)),
            130.0
        );
        assert_eq!(initial_column_width(Column::Ip, Some(-10.0)), 130.0);
        assert_eq!(initial_column_width(Column::Ip, Some(5000.0)), 130.0);
        // A width valid for another column can still be below this one.
        assert_eq!(initial_column_width(Column::Rtt, Some(60.0)), 60.0);
        assert_eq!(initial_column_width(Column::Hostname, Some(60.0)), 220.0);
    }

    /// T9.7-B: the last column ignores the saved width (remainder with
    /// the same minimum as before); a valid saved width changes only the
    /// initial width of the other columns.
    #[test]
    fn column_def_last_column_ignores_saved_width() {
        assert_eq!(
            column_def(Column::Vendor, true, Some(500.0)),
            TableColumn::remainder().at_least(160.0)
        );
        assert_eq!(
            column_def(Column::Banner, true, Some(5000.0)),
            TableColumn::remainder().at_least(320.0)
        );
        // Valid saved width: the initial width changes, the minimum stays.
        assert_eq!(
            column_def(Column::Hostname, false, Some(200.0)),
            TableColumn::initial(200.0).at_least(80.0)
        );
        // Invalid saved width: the default initial width is used.
        assert_eq!(
            column_def(Column::Hostname, false, Some(5000.0)),
            TableColumn::initial(220.0).at_least(80.0)
        );
    }

    /// T9.7-C3: non-finite or non-positive measured widths are ignored,
    /// for more than one column.
    #[test]
    fn column_width_action_ignores_invalid_widths() {
        for col in [Column::Ip, Column::Hostname] {
            assert_eq!(
                column_width_action(col, f32::NAN),
                ColumnWidthAction::Ignore
            );
            assert_eq!(
                column_width_action(col, f32::INFINITY),
                ColumnWidthAction::Ignore
            );
            assert_eq!(
                column_width_action(col, f32::NEG_INFINITY),
                ColumnWidthAction::Ignore
            );
            assert_eq!(column_width_action(col, 0.0), ColumnWidthAction::Ignore);
            assert_eq!(column_width_action(col, -1.0), ColumnWidthAction::Ignore);
        }
    }

    /// T9.7-C3: a measured width equal to (or within 0.5 pt of) the
    /// default clears the saved width; a clearly different one is saved.
    /// Tested on two columns with different defaults (Ip: 130.0,
    /// Hostname: 220.0).
    #[test]
    fn column_width_action_clears_or_saves_against_default() {
        // Exact default: cleared.
        assert_eq!(
            column_width_action(Column::Ip, 130.0),
            ColumnWidthAction::Clear
        );
        assert_eq!(
            column_width_action(Column::Hostname, 220.0),
            ColumnWidthAction::Clear
        );
        // Within 0.5 pt of the default: cleared too.
        assert_eq!(
            column_width_action(Column::Ip, 130.3),
            ColumnWidthAction::Clear
        );
        assert_eq!(
            column_width_action(Column::Hostname, 219.6),
            ColumnWidthAction::Clear
        );
        // Clearly different: saved as measured.
        assert_eq!(
            column_width_action(Column::Ip, 135.0),
            ColumnWidthAction::Save(135.0)
        );
        assert_eq!(
            column_width_action(Column::Hostname, 225.0),
            ColumnWidthAction::Save(225.0)
        );
    }

    /// T9.7-C3b: headless probe for the width measurement. Draws the
    /// results table for a few frames with a headless egui context and a
    /// fixed window size (deterministic available width). The table state
    /// (the column widths) lives in the egui context, so each phase uses a
    /// fresh context: a saved width is only used as the *initial* width when
    /// there is no stored table state yet. With the default settings every
    /// measured width matches the default initial width, so nothing is saved
    /// and the width map stays empty. With `Ip` saved at 200.0 the column
    /// starts at 200.0 and is measured back unchanged.
    #[test]
    fn measured_widths_follow_saved_width_in_table() {
        use netward_core::result::ScanEvent;

        // Fixed window size: the available width (and therefore the measured
        // widths) is deterministic.
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1280.0, 800.0));

        let mut app = App::with_config_path(None);
        for ip in ["10.0.0.1", "10.0.0.2", "10.0.0.3"] {
            app.state.apply_event(ScanEvent::HostDone(host_ip(ip)));
        }

        // Phase 1 - default settings: every measured width matches the
        // default, so the width map stays empty.
        let ctx = egui::Context::default();
        for _ in 0..5 {
            let input = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            ctx.run_ui(input, |ui| app.show_table(ui))
                .drop_without_applying_deltas();
        }
        assert!(
            app.state.column_widths().is_empty(),
            "expected no saved widths, got {:?}",
            app.state.column_widths()
        );

        // Phase 2 - a saved width is used as the initial width (fresh context,
        // so there is no stored table state) and measured back unchanged.
        app.state.set_column_width(Column::Ip, 200.0);
        let ctx = egui::Context::default();
        for _ in 0..5 {
            let input = egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            };
            ctx.run_ui(input, |ui| app.show_table(ui))
                .drop_without_applying_deltas();
        }
        assert_eq!(
            app.state.column_width(Column::Ip),
            Some(200.0),
            "expected Ip=200.0, got {:?}",
            app.state.column_widths()
        );
    }

    #[test]
    fn app_new_cerca_vuota() {
        let app = App::with_config_path(None);
        assert!(app.search_text.is_empty());
        assert!(app.state.text_filter.is_empty());
    }

    #[test]
    fn app_new_inizializza_valori_di_default() {
        let app = App::with_config_path(None);
        assert_eq!(app.start_ip, "192.168.1.1");
        assert_eq!(app.end_ip, "192.168.1.254");
        assert_eq!(app.prefs.timeout_ms, 1000);
        assert_eq!(app.prefs.threads, 200);
        assert_eq!(app.prefs.ports_text, "22,80,443");
        // Campi di rilevamento: i predefiniti del core (T6.7c).
        let d = netward_core::config::ScanConfig::default();
        assert_eq!(app.prefs.tcp_probe, d.tcp_probe);
        assert_eq!(app.prefs.retries, d.retries);
        assert_eq!(app.prefs.retry_timeout_ms, d.retry_timeout_ms);
        assert_eq!(app.prefs.arp_detect, d.arp_detect);
        assert!(
            app.worker.is_some(),
            "il runtime deve crearsi in ambiente normale"
        );
        assert!(app.state.status_message.is_empty());
        assert_eq!(app.state.phase, ScanPhase::Idle);
    }

    #[test]
    fn app_new_inizializza_dialoghi_chiusi() {
        let app = App::with_config_path(None);
        assert!(!app.export_open);
        assert!(!app.prefs_open);
        assert!(app.prefs_error.is_empty());
        assert_eq!(app.export_format, ExportFormat::Csv);
        assert_eq!(app.export_path, default_export_path());
        assert_eq!(app.prefs_draft.timeout_ms, app.prefs.timeout_ms);
        assert_eq!(app.prefs_draft.threads, app.prefs.threads);
        assert_eq!(app.prefs_draft.ports_text, app.prefs.ports_text);
        assert_eq!(app.prefs_draft.tcp_probe, app.prefs.tcp_probe);
        assert_eq!(app.prefs_draft.probe_ports_text, app.prefs.probe_ports_text);
        assert_eq!(app.prefs_draft.retries, app.prefs.retries);
        assert_eq!(app.prefs_draft.retry_timeout_ms, app.prefs.retry_timeout_ms);
        assert_eq!(app.prefs_draft.arp_detect, app.prefs.arp_detect);
    }

    #[test]
    fn default_export_path_finisce_in_netward_csv() {
        let path = default_export_path();
        assert!(
            path.ends_with("netward.csv"),
            "atteso ~/netward.csv, ottenuto {path}"
        );
    }

    #[test]
    fn export_format_name_copre_tutti_i_formati() {
        assert_eq!(export_format_name(ExportFormat::Csv), "CSV");
        assert_eq!(export_format_name(ExportFormat::Json), "JSON");
        assert_eq!(export_format_name(ExportFormat::Txt), "TXT");
    }

    #[test]
    fn export_extension_copre_tutti_i_formati() {
        assert_eq!(export_extension(ExportFormat::Csv), "csv");
        assert_eq!(export_extension(ExportFormat::Json), "json");
        assert_eq!(export_extension(ExportFormat::Txt), "txt");
    }

    #[test]
    fn path_with_format_extension_sostituisce_estensioni_note() {
        // Da netward.csv a Json e a Txt.
        assert_eq!(
            path_with_format_extension("/tmp/netward.csv", ExportFormat::Json),
            "/tmp/netward.json"
        );
        assert_eq!(
            path_with_format_extension("/tmp/netward.csv", ExportFormat::Txt),
            "/tmp/netward.txt"
        );
        // Maiuscole/minuscole non fanno differenza.
        assert_eq!(
            path_with_format_extension("NETWARD.CSV", ExportFormat::Json),
            "NETWARD.json"
        );
        // Estensione sconosciuta: percorso invariato.
        assert_eq!(
            path_with_format_extension("/tmp/risultati.dati", ExportFormat::Json),
            "/tmp/risultati.dati"
        );
        // Percorso senza estensione: invariato.
        assert_eq!(
            path_with_format_extension("/tmp/netward", ExportFormat::Json),
            "/tmp/netward"
        );
        // Percorso vuoto (anche con spazi): invariato.
        assert_eq!(path_with_format_extension("", ExportFormat::Json), "");
        assert_eq!(path_with_format_extension("   ", ExportFormat::Json), "   ");
        // ".csv" e un file nascosto senza estensione: invariato.
        assert_eq!(
            path_with_format_extension(".csv", ExportFormat::Json),
            ".csv"
        );
    }

    #[test]
    fn set_export_format_aggiorna_il_percorso() {
        let mut app = App::with_config_path(None);
        app.export_path = "/tmp/netward.csv".to_string();
        app.set_export_format(ExportFormat::Json);
        assert_eq!(app.export_format, ExportFormat::Json);
        assert_eq!(app.export_path, "/tmp/netward.json");
        app.set_export_format(ExportFormat::Txt);
        assert_eq!(app.export_path, "/tmp/netward.txt");
        // Stesso formato: nessun cambiamento.
        let before = app.export_path.clone();
        app.set_export_format(ExportFormat::Txt);
        assert_eq!(app.export_path, before);
    }

    #[test]
    fn dialog_start_percorso_completo_con_cartella_esistente() {
        let dir = std::env::temp_dir();
        let path = dir
            .join("netward_test_dialog.csv")
            .to_string_lossy()
            .into_owned();
        let (got_dir, name) = dialog_start(&path, ExportFormat::Csv);
        assert_eq!(got_dir, Some(dir));
        assert_eq!(name, "netward_test_dialog.csv");
    }

    #[test]
    fn dialog_start_solo_nome_tiene_il_nome_e_cartella_al_sistema() {
        // Solo il nome del file: il nome viene tenuto, la cartella no.
        let (dir, name) = dialog_start("risultati.csv", ExportFormat::Json);
        assert_eq!(dir, None);
        assert_eq!(name, "risultati.csv");
    }

    #[test]
    fn dialog_start_percorso_vuoto_usa_il_nome_di_default() {
        for path in ["", "   "] {
            let (dir, name) = dialog_start(path, ExportFormat::Txt);
            assert_eq!(dir, None);
            assert_eq!(name, "netward.txt");
        }
        // Il nome di default segue il formato scelto.
        assert_eq!(dialog_start("", ExportFormat::Csv).1, "netward.csv");
        assert_eq!(dialog_start("", ExportFormat::Json).1, "netward.json");
    }

    #[test]
    fn dialog_start_cartella_inesistente_usa_il_nome_di_default() {
        let (dir, name) = dialog_start(
            "/nonexistent_cartella_netward/netward.csv",
            ExportFormat::Csv,
        );
        assert_eq!(dir, None);
        assert_eq!(name, "netward.csv");
    }

    /// Costruisce un HostResult minimale con solo l'IP.
    fn host_ip(ip: &str) -> HostResult {
        HostResult {
            ip: ip.parse().expect("IP di prova valido"),
            values: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn sort_rows_by_ip_ordina_numericamente() {
        let mut rows = vec![
            host_ip("10.0.0.10"),
            host_ip("192.168.1.1"),
            host_ip("10.0.0.2"),
        ];
        sort_rows_by_ip(&mut rows);
        let ips: Vec<String> = rows.iter().map(|r| r.ip.to_string()).collect();
        assert_eq!(ips, vec!["10.0.0.2", "10.0.0.10", "192.168.1.1"]);
    }

    #[test]
    fn write_export_csv_contiene_le_righe_ordinate() {
        let path = std::env::temp_dir().join(format!(
            "netward_gui_export_test_{}.csv",
            std::process::id()
        ));
        let mut rows = vec![host_ip("10.0.0.2"), host_ip("10.0.0.1")];
        sort_rows_by_ip(&mut rows);
        write_export(&rows, ExportFormat::Csv, &path).expect("scrittura riuscita");
        let content = std::fs::read_to_string(&path).expect("file leggibile");
        std::fs::remove_file(&path).ok();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(
            lines[0],
            "ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner"
        );
        assert_eq!(lines.len(), 3);
        assert!(lines[1].starts_with("10.0.0.1,"));
        assert!(lines[2].starts_with("10.0.0.2,"));
    }

    /// Il messaggio di esportazione riuscita in italiano (T7.6): il testo e
    /// tradotto, la lingua e fissata per il solo thread di test.
    #[test]
    fn do_export_senza_righe_scive_file_con_solo_intestazione() {
        i18n::with_language("it", || {
            let mut app = App::with_config_path(None);
            let path = std::env::temp_dir().join(format!(
                "netward_gui_export_test_vuoto_{}.csv",
                std::process::id()
            ));
            app.export_path = path.to_string_lossy().into_owned();
            app.export_format = ExportFormat::Csv;
            assert!(app.do_export());
            let content = std::fs::read_to_string(&path).expect("file leggibile");
            std::fs::remove_file(&path).ok();
            assert_eq!(
                content,
                "ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner\n"
            );
            assert!(app.state.status_message.contains("0 righe"));
        });
    }

    /// Il messaggio di percorso vuoto in italiano (T7.6).
    #[test]
    fn do_export_con_percorso_vuoto_segna_errore() {
        i18n::with_language("it", || {
            let mut app = App::with_config_path(None);
            app.export_path = "   ".to_string();
            assert!(!app.do_export());
            assert_eq!(app.state.status_message, "Percorso di export vuoto.");
        });
    }

    /// L'errore di esportazione in italiano (T7.6): prefisso tradotto, il
    /// dettaglio del sistema (io::Error) resta com'e.
    #[test]
    fn do_export_su_percorso_non_valido_segna_errore() {
        i18n::with_language("it", || {
            let mut app = App::with_config_path(None);
            // Una directory al posto del file: la creazione fallisce.
            app.export_path = std::env::temp_dir().to_string_lossy().into_owned();
            assert!(!app.do_export());
            assert!(app.state.status_message.starts_with("Export fallito:"));
        });
    }

    /// Il messaggio di esportazione riuscita in inglese (T7.6): segnaposto
    /// `{count}` e `{path}` sostituiti, forma neutra senza plurali.
    #[test]
    fn do_export_messaggio_successo_in_inglese() {
        i18n::with_language("en", || {
            let mut app = App::with_config_path(None);
            let path = std::env::temp_dir().join(format!(
                "netward_gui_export_test_en_{}.csv",
                std::process::id()
            ));
            let path_str = path.to_string_lossy().into_owned();
            app.export_path = path_str.clone();
            app.export_format = ExportFormat::Csv;
            assert!(app.do_export());
            std::fs::remove_file(&path).ok();
            assert_eq!(
                app.state.status_message,
                format!("Exported 0 rows to {path_str}")
            );
        });
    }

    /// Il messaggio di percorso vuoto in inglese (T7.6).
    #[test]
    fn do_export_percorso_vuoto_in_inglese() {
        i18n::with_language("en", || {
            let mut app = App::with_config_path(None);
            app.export_path = "   ".to_string();
            assert!(!app.do_export());
            assert_eq!(app.state.status_message, "Export path is empty.");
        });
    }

    #[test]
    fn default_config_path_corrisponde_alle_variabili_ambiente() {
        // Il calcolo reale vive solo in `default_config_path`: qui verifichiamo
        // che resti coerente con `settings::config_path` e le variabili
        // d'ambiente correnti, senza leggere ne scrivere alcun file.
        let expected = settings::config_path(
            std::env::var("HOME").ok().as_deref(),
            std::env::var("XDG_CONFIG_HOME").ok().as_deref(),
            cfg!(target_os = "macos"),
        );
        assert_eq!(default_config_path(), expected);
    }

    #[test]
    fn save_settings_senza_percorso_e_un_noop() {
        let mut app = App::with_config_path(None);
        // Con percorso `None` il salvataggio non deve toccare nessun file
        // ne scrivere messaggi di errore.
        app.save_settings();
        assert!(app.config_path.is_none());
        assert!(app.state.status_message.is_empty());
    }

    #[test]
    fn with_config_path_carica_da_file_temporaneo() {
        // Percorso univoco (pid + contatore) dentro la directory temporanea:
        // nessun test tocca la cartella reale dell'utente.
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("netward_gui_app_cfg_{}_{}", std::process::id(), n));
        let path = dir.join("config.toml");
        std::fs::create_dir_all(&dir).expect("cartella di test creata");
        std::fs::write(
            &path,
            "timeout_ms = 500\nstart_ip = \"10.0.0.1\"\nend_ip = \"10.0.0.9\"\n",
        )
        .expect("file di test scritto");
        let app = App::with_config_path(Some(path.clone()));
        assert_eq!(app.start_ip, "10.0.0.1");
        assert_eq!(app.end_ip, "10.0.0.9");
        assert_eq!(app.prefs.timeout_ms, 500);
        assert!(app.state.status_message.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// T9.7-C2: the `[column_widths]` table of the settings file is
    /// loaded into the state at startup (keyed by `Column::name()`).
    #[test]
    fn with_config_path_loads_column_widths_from_file() {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("netward_gui_app_cw_{}_{}", std::process::id(), n));
        let path = dir.join("config.toml");
        std::fs::create_dir_all(&dir).expect("test dir created");
        std::fs::write(&path, "[column_widths]\nIp = 150.0\n").expect("test file written");
        let app = App::with_config_path(Some(path.clone()));
        assert_eq!(app.state.column_width(Column::Ip), Some(150.0));
        // Columns not in the file keep no saved width.
        assert_eq!(app.state.column_width(Column::Rtt), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// T9.7-C2: `save_settings` writes the tracked column widths, so a
    /// reload of the same file finds them again.
    #[test]
    fn save_settings_persists_column_widths() {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "netward_gui_app_cw_save_{}_{}",
            std::process::id(),
            n
        ));
        let path = dir.join("config.toml");
        std::fs::create_dir_all(&dir).expect("test dir created");
        let mut app = App::with_config_path(Some(path.clone()));
        app.state.set_column_width(Column::Ip, 150.0);
        app.save_settings();
        // Reloading the file: the width is present.
        let reloaded = App::with_config_path(Some(path.clone()));
        assert_eq!(reloaded.state.column_width(Column::Ip), Some(150.0));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// T9.7-C2: an absurd width in the file (above the maximum) is
    /// discarded by the sanitizer: no saved width after startup.
    #[test]
    fn with_config_path_discards_absurd_column_width() {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "netward_gui_app_cw_bad_{}_{}",
            std::process::id(),
            n
        ));
        let path = dir.join("config.toml");
        std::fs::create_dir_all(&dir).expect("test dir created");
        std::fs::write(&path, "[column_widths]\nIp = 5000.0\n").expect("test file written");
        let app = App::with_config_path(Some(path.clone()));
        assert_eq!(app.state.column_width(Column::Ip), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `with_config_path` carica il campo `language` dal file (T7.5) ma NON
    /// cambia la lingua globale (lo fa solo `App::new`, mai nei test).
    #[test]
    fn with_config_path_carica_language_senza_toccare_il_globale() {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("netward_gui_app_lang_{}_{}", std::process::id(), n));
        let path = dir.join("config.toml");
        std::fs::create_dir_all(&dir).expect("cartella di test creata");
        std::fs::write(&path, "language = \"it\"\n").expect("file di test scritto");
        let before = i18n::current_language();
        let app = App::with_config_path(Some(path.clone()));
        assert_eq!(app.language, "it");
        // La lingua globale non e cambiata da with_config_path.
        assert_eq!(i18n::current_language(), before);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Senza file di impostazioni `language` vale "auto" (T7.5).
    #[test]
    fn with_config_path_senza_file_language_auto() {
        let app = App::with_config_path(None);
        assert_eq!(app.language, "auto");
    }

    /// T9.2b: the theme choice is loaded from the settings file; an
    /// unknown or missing value becomes Auto, never an error.
    #[test]
    fn theme_choice_loaded_from_file() {
        let dir = std::env::temp_dir().join(format!("netward_theme_app_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join("config.toml");
        std::fs::write(&path, "theme = \"dark\"\n").unwrap();
        let app = App::with_config_path(Some(path.clone()));
        assert_eq!(app.theme_choice(), ThemeChoice::Dark);
        // Unknown value: Auto, no error.
        std::fs::write(&path, "theme = \"xx\"\n").unwrap();
        let app = App::with_config_path(Some(path.clone()));
        assert_eq!(app.theme_choice(), ThemeChoice::Auto);
        // Missing field: Auto.
        std::fs::write(&path, "timeout_ms = 500\n").unwrap();
        let app = App::with_config_path(Some(path));
        assert_eq!(app.theme_choice(), ThemeChoice::Auto);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// T7.8: il messaggio di avvio per un file corrotto e costruito nella
    /// lingua in uso al momento della formattazione. Un file corrotto non
    /// puo portare il proprio campo `language` (il TOML non si legge), quindi
    /// la lingua italiana e fissata per il solo thread di test con
    /// `with_language`: in produzione `App::new` legge `language` dal file e
    /// lo applica prima di `from_loaded`. La lingua globale non viene
    /// cambiata (solo `App::new` lo fa, mai nei test).
    #[test]
    fn messaggio_di_avvio_in_italiano_con_file_corrotto() {
        i18n::with_language("it", || {
            static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "netward_gui_app_corrotto_{}_{}",
                std::process::id(),
                n
            ));
            let path = dir.join("config.toml");
            std::fs::create_dir_all(&dir).expect("cartella di test creata");
            // TOML non valido: errore di sintassi alla riga 2.
            std::fs::write(&path, "timeout_ms = 500\nthreads = = 50\n")
                .expect("file di test scritto");
            let loaded = load_config(Some(path.as_path()));
            // Il file corrotto produce un errore strutturato (senza testo) e
            // la lingua non e leggibile: resta il predefinito "auto".
            assert_eq!(loaded.load_errors.len(), 1);
            assert_eq!(loaded.language, "auto");
            // Il messaggio di avvio, formattato nella lingua in uso (qui
            // italiana), e in italiano e riporta percorso e numero di riga.
            let msg = settings::format_load_error(&loaded.load_errors[0], &path);
            assert!(msg.contains("non valide"), "msg: {msg}");
            assert!(msg.contains("(riga 2)"), "msg: {msg}");
            assert!(msg.contains("valori predefiniti"), "msg: {msg}");
            std::fs::remove_dir_all(&dir).ok();
        });
    }

    /// T9.6: the debounce does not save while the state keeps changing
    /// and saves once the state has been stable for the debounce
    /// duration. The instants are passed in: no sleep in the test.
    #[test]
    fn window_save_debounce_waits_for_stability() {
        let t0 = Instant::now();
        let debounce = Duration::from_millis(1000);
        let mut save = WindowSaveState::new(None);
        let a = WindowState {
            size: (1000.0, 640.0),
            maximized: false,
        };
        let b = WindowState {
            size: (1200.0, 800.0),
            maximized: false,
        };
        // First change: pending starts, nothing saved yet.
        assert!(!save.update(a, t0, debounce));
        // Still changing: the timer restarts, nothing saved.
        assert!(!save.update(b, t0 + Duration::from_millis(900), debounce));
        // Stable but not yet for the full debounce: nothing saved.
        assert!(!save.update(b, t0 + Duration::from_millis(1500), debounce));
        // Stable for at least the debounce: save due.
        assert!(save.update(b, t0 + Duration::from_millis(1900), debounce));
        // After the save, the same state is not saved again.
        save.mark_saved(b);
        assert!(!save.update(b, t0 + Duration::from_millis(2000), debounce));
    }

    /// T9.6: a state already on disk (the one loaded from the file) is
    /// not rewritten when it does not change.
    #[test]
    fn window_save_debounce_skips_unchanged_state() {
        let t0 = Instant::now();
        let debounce = Duration::from_secs(1);
        let a = WindowState {
            size: (1000.0, 640.0),
            maximized: false,
        };
        let mut save = WindowSaveState::new(Some(a));
        assert!(!save.update(a, t0, debounce));
        assert!(!save.update(a, t0 + Duration::from_secs(5), debounce));
        assert!(save.pending.is_none());
    }

    /// T9.6: the maximized flag is part of the state: changing only the
    /// flag restarts the debounce like a size change.
    #[test]
    fn window_save_debounce_tracks_maximized_flag() {
        let t0 = Instant::now();
        let debounce = Duration::from_secs(1);
        let normal = WindowState {
            size: (1000.0, 640.0),
            maximized: false,
        };
        let maximized = WindowState {
            size: (1000.0, 640.0),
            maximized: true,
        };
        let mut save = WindowSaveState::new(None);
        assert!(!save.update(normal, t0, debounce));
        // Only the flag changed: pending restarts from this instant.
        assert!(!save.update(maximized, t0 + Duration::from_millis(500), debounce));
        // 900ms after the restart: not due yet. Without the restart it
        // would have been due, since 1400ms > 1000ms from t0.
        assert!(!save.update(maximized, t0 + Duration::from_millis(1400), debounce));
        // 1100ms after the restart: due.
        assert!(save.update(maximized, t0 + Duration::from_millis(1600), debounce));
    }

    /// T9.6: `initial_window_state_from` never panics and always returns
    /// a usable size (finite, within [MIN, MAX]), whatever the settings
    /// file contains. Uses temporary files with a pid-based unique path
    /// (like the other GUI tests): the real user configuration is never
    /// read. For a valid file the result equals the written values; for
    /// absurd values (NaN, 0, 99999, negative), a missing file and a
    /// non-TOML file the defaults are used.
    #[test]
    fn initial_window_state_is_always_usable() {
        // Pid-based unique directory (like settings.rs): no test touches
        // the real user folder. Removed at the start (leftovers from a
        // previous crashed run) and at the end.
        let dir =
            std::env::temp_dir().join(format!("netward_gui_app_winstate_{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("test dir created");

        // Writes a config file with `content` and reads the window state
        // back from it through the internal function.
        let read_from = |name: &str, content: &str| -> (f32, f32, bool) {
            let path = dir.join(name);
            std::fs::write(&path, content).expect("test file written");
            initial_window_state_from(Some(path.as_path()))
        };

        // 1. No path: defaults, usable, not maximized.
        let (w, h, m) = initial_window_state_from(None);
        assert_usable_size(w, h);
        assert!(!m);
        assert_eq!(
            (w, h),
            (
                settings::DEFAULT_WINDOW_WIDTH,
                settings::DEFAULT_WINDOW_HEIGHT
            )
        );

        // 2. Valid file: the written values are returned unchanged.
        let (w, h, m) = read_from(
            "valid.toml",
            "window_width = 1200.0\nwindow_height = 800.0\nwindow_maximized = true\n",
        );
        assert_usable_size(w, h);
        assert_eq!((w, h, m), (1200.0, 800.0, true));

        // 3. Absurd values. NaN and 99999 in one file: NaN is discarded
        //    (default width) and 99999 is clamped to MAX (height). The
        //    clamped height proves the file was parsed: an invalid file
        //    would fall back to the default height instead.
        let (w, h, _m) = read_from(
            "absurd_nan_big.toml",
            "window_width = nan\nwindow_height = 99999.0\n",
        );
        assert_usable_size(w, h);
        assert_eq!(
            (w, h),
            (settings::DEFAULT_WINDOW_WIDTH, settings::MAX_WINDOW_SIZE)
        );
        // 0 and negative: both discarded, defaults used.
        let (w, h, _m) = read_from(
            "absurd_zero_neg.toml",
            "window_width = 0.0\nwindow_height = -5.0\n",
        );
        assert_usable_size(w, h);
        assert_eq!(
            (w, h),
            (
                settings::DEFAULT_WINDOW_WIDTH,
                settings::DEFAULT_WINDOW_HEIGHT
            )
        );

        // 4. Missing file: defaults, usable.
        let missing = dir.join("does_not_exist.toml");
        let (w, h, m) = initial_window_state_from(Some(missing.as_path()));
        assert_usable_size(w, h);
        assert!(!m);
        assert_eq!(
            (w, h),
            (
                settings::DEFAULT_WINDOW_WIDTH,
                settings::DEFAULT_WINDOW_HEIGHT
            )
        );

        // 5. Non-TOML file: defaults, usable.
        let (w, h, _m) = read_from("not_toml.toml", "this is not valid toml {{{\n");
        assert_usable_size(w, h);
        assert_eq!(
            (w, h),
            (
                settings::DEFAULT_WINDOW_WIDTH,
                settings::DEFAULT_WINDOW_HEIGHT
            )
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Asserts a window size is usable: finite and within [MIN, MAX].
    fn assert_usable_size(width: f32, height: f32) {
        assert!(width.is_finite() && height.is_finite());
        assert!(width >= settings::MIN_WINDOW_WIDTH);
        assert!(height >= settings::MIN_WINDOW_HEIGHT);
        assert!(width <= settings::MAX_WINDOW_SIZE);
        assert!(height <= settings::MAX_WINDOW_SIZE);
    }

    /// T9.6: `App` initializes the window tracking from the settings
    /// file: the last "normal" size is the sanitized saved size and the
    /// maximized flag comes from the file.
    #[test]
    fn app_initializes_window_state_from_file() {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("netward_gui_app_win_{}_{}", std::process::id(), n));
        let path = dir.join("config.toml");
        std::fs::create_dir_all(&dir).expect("cartella di test creata");
        std::fs::write(
            &path,
            "window_width = 1200.0\nwindow_height = 800.0\nwindow_maximized = true\n",
        )
        .expect("file di test scritto");
        let app = App::with_config_path(Some(path.clone()));
        assert_eq!(app.last_normal_size, (1200.0, 800.0));
        assert!(app.window_maximized);
        assert!(!app.window_fit_checked);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `severity_color` returns three distinct colors in the dark palette
    /// (T9.3b): Info = accent, Warning = warn, Error = error.
    #[test]
    fn severity_color_is_distinct_in_dark_theme() {
        let p = theme::Palette::dark();
        let info = severity_color(&p, StatusSeverity::Info);
        let warning = severity_color(&p, StatusSeverity::Warning);
        let error = severity_color(&p, StatusSeverity::Error);
        assert_eq!(info, p.accent);
        assert_eq!(warning, p.warn);
        assert_eq!(error, p.error);
        assert_ne!(info, warning);
        assert_ne!(warning, error);
        assert_ne!(info, error);
    }

    /// `severity_color` returns three distinct colors in the light palette
    /// (T9.3b).
    #[test]
    fn severity_color_is_distinct_in_light_theme() {
        let p = theme::Palette::light();
        let info = severity_color(&p, StatusSeverity::Info);
        let warning = severity_color(&p, StatusSeverity::Warning);
        let error = severity_color(&p, StatusSeverity::Error);
        assert_eq!(info, p.accent);
        assert_eq!(warning, p.warn);
        assert_eq!(error, p.error);
        assert_ne!(info, warning);
        assert_ne!(warning, error);
        assert_ne!(info, error);
    }

    /// T9.9-C2: builds an alive host (ping `Alive`) without any MAC
    /// value, like the `host_con_testi` helper in the state.rs tests.
    fn alive_host_without_mac(ip: &str) -> HostResult {
        let mut values = std::collections::BTreeMap::new();
        values.insert(
            "ping".to_string(),
            netward_core::result::FetchValue::Alive { rtt_ms: 1 },
        );
        HostResult {
            ip: ip.parse().expect("valid test IP"),
            values,
        }
    }

    /// T9.9-C2: on macOS with no ARP file set, an alive host without a
    /// MAC triggers the "no MAC found" hint: the status message contains
    /// the translated text and the severity is at least Warning.
    #[test]
    fn apply_arp_hint_after_scan_shows_hint_on_macos_without_arp_file() {
        i18n::with_language("en", || {
            let hint = i18n::tr("gui_status_arp_hint");
            let mut app = App::with_config_path(None);
            app.state
                .apply_event(netward_core::result::ScanEvent::HostDone(
                    alive_host_without_mac("10.0.0.1"),
                ));
            app.apply_arp_hint_after_scan(true);
            assert!(
                app.state.status_message.contains(&hint),
                "status: {}",
                app.state.status_message
            );
            assert!(app.state.status_severity >= StatusSeverity::Warning);
        });
    }

    /// T9.9-C2: off macOS the hint is never shown, even with an alive
    /// host without a MAC and no ARP file set.
    #[test]
    fn apply_arp_hint_after_scan_no_hint_off_macos() {
        i18n::with_language("en", || {
            let mut app = App::with_config_path(None);
            app.state
                .apply_event(netward_core::result::ScanEvent::HostDone(
                    alive_host_without_mac("10.0.0.1"),
                ));
            app.apply_arp_hint_after_scan(false);
            assert!(app.state.status_message.is_empty());
            assert_eq!(app.state.status_severity, StatusSeverity::Info);
        });
    }

    /// T9.9-C2: with an ARP file set in the preferences the hint is not
    /// shown, even on macOS.
    #[test]
    fn apply_arp_hint_after_scan_no_hint_when_arp_file_set() {
        i18n::with_language("en", || {
            let mut app = App::with_config_path(None);
            app.prefs.arp_file_text = "/tmp/x.txt".to_string();
            app.state
                .apply_event(netward_core::result::ScanEvent::HostDone(
                    alive_host_without_mac("10.0.0.1"),
                ));
            app.apply_arp_hint_after_scan(true);
            assert!(app.state.status_message.is_empty());
            assert_eq!(app.state.status_severity, StatusSeverity::Info);
        });
    }
}
