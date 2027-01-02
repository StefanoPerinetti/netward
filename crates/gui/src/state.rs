use netward_core::{
    config::ScanConfig,
    i18n, ports_spec,
    result::{FetchValue, HostResult, ScanEvent},
};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanPhase {
    Idle,
    Running,
    Stopping,
    Finished,
}

/// Severity of a status bar message (T9.3b). Ordered Info < Warning <
/// Error: when several messages are merged into the status bar, the
/// highest severity wins. The default is [`StatusSeverity::Info`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum StatusSeverity {
    /// Informational message (e.g. the export succeeded).
    #[default]
    Info,
    /// Warning message (e.g. reduced concurrency).
    Warning,
    /// Error message (e.g. the scan could not start).
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    Ip,
    Status,
    Rtt,
    Hostname,
    Ports,
    Mac,
    Vendor,
    Banner,
}

impl Column {
    /// Identificatore stabile della colonna, usato come chiave nel file di
    /// configurazione e nell'id della tabella: NON tradurre (vedi
    /// `docs/I18N.md`). L'etichetta mostrata nell'intestazione e in
    /// `label()`, che cambia con la lingua.
    pub fn name(&self) -> &'static str {
        match self {
            Column::Ip => "Ip",
            Column::Status => "Stato",
            Column::Rtt => "RTT",
            Column::Hostname => "Hostname",
            Column::Ports => "Porte",
            Column::Mac => "MAC",
            Column::Vendor => "Vendor",
            Column::Banner => "Banner",
        }
    }

    /// Etichetta tradotta per l'intestazione della colonna (T7.5): chiave
    /// `gui_col_<nome>` nella lingua in uso. A differenza di `name()`
    /// cambia con la lingua ed e solo per il disegno.
    pub fn label(&self) -> String {
        let key = match self {
            Column::Ip => "gui_col_ip",
            Column::Status => "gui_col_status",
            Column::Rtt => "gui_col_rtt",
            Column::Hostname => "gui_col_hostname",
            Column::Ports => "gui_col_ports",
            Column::Mac => "gui_col_mac",
            Column::Vendor => "gui_col_vendor",
            Column::Banner => "gui_col_banner",
        };
        i18n::tr(key)
    }

    /// Converte un nome in `Column`; `None` se il nome non corrisponde a
    /// nessuna colonna nota (i nomi sono case-sensitive).
    pub fn from_name(name: &str) -> Option<Column> {
        match name {
            "Ip" => Some(Column::Ip),
            "Stato" => Some(Column::Status),
            "RTT" => Some(Column::Rtt),
            "Hostname" => Some(Column::Hostname),
            "Porte" => Some(Column::Ports),
            "MAC" => Some(Column::Mac),
            "Vendor" => Some(Column::Vendor),
            "Banner" => Some(Column::Banner),
            _ => None,
        }
    }
}

/// Tutte le colonne in ordine canonico (Ip, Stato, RTT, Hostname, Porte,
/// MAC, Vendor, Banner). Usato dal menu "Colonne" della GUI e per
/// reinserire una colonna nella posizione corretta quando la si mostra di
/// nuovo.
pub const ALL_COLUMNS: [Column; 8] = [
    Column::Ip,
    Column::Status,
    Column::Rtt,
    Column::Hostname,
    Column::Ports,
    Column::Mac,
    Column::Vendor,
    Column::Banner,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDir {
    Asc,
    Desc,
}

/// Preferenze modificabili dal dialog (in memoria; il salvataggio su file e in Fase 4).
#[derive(Debug, Clone)]
pub struct Preferences {
    pub timeout_ms: u64,
    pub threads: usize,
    pub ports_text: String,
    /// Se true, il rilevamento degli host usa anche sonde TCP sulle porte
    /// indicate in `probe_ports_text`.
    pub tcp_probe: bool,
    /// Porte di rilevamento TCP, come testo (es. "80,443").
    pub probe_ports_text: String,
    /// Tentativi extra per gli host rimasti senza risposta (0 per
    /// disattivarli).
    pub retries: u32,
    /// Finestra di ogni tentativo extra, in millisecondi.
    pub retry_timeout_ms: u64,
    /// Se true, la tabella ARP viene usata per riconoscere gli host presenti.
    pub arp_detect: bool,
    /// Path of an ARP table file; empty = use the system table (T9.9-A).
    pub arp_file_text: String,
}

/// Limiti numerici delle preferenze (T7.7): validazione e messaggi
/// condivisi. I testi tradotti usano i segnaposto `{min}` e `{max}`
/// riempiti da queste costanti, non numeri scritti a mano nei file di
/// traduzione.
pub(crate) const MIN_THREADS: usize = 1;
/// Massimo numero di thread ammesso nelle preferenze.
pub(crate) const MAX_THREADS: usize = 5000;
/// Minimo numero di tentativi aggiuntivi di rilevamento (0 per
/// disattivarli).
pub(crate) const MIN_RETRIES: u32 = 0;
/// Massimo numero di tentativi aggiuntivi di rilevamento.
pub(crate) const MAX_RETRIES: u32 = 10;
/// Minimo della finestra di ogni tentativo extra, in millisecondi.
pub(crate) const MIN_RETRY_TIMEOUT_MS: u64 = 1;
/// Massimo della finestra di ogni tentativo extra, in millisecondi.
pub(crate) const MAX_RETRY_TIMEOUT_MS: u64 = 600_000;

impl Preferences {
    /// Converte in ScanConfig; errore leggibile se le porte non sono valide.
    /// I messaggi sono tradotti nella lingua in uso (T7.7): i limiti
    /// numerici arrivano dalle costanti del modulo con i segnaposto
    /// `{min}`, `{max}` e `{value}`, non scritti nei testi.
    pub fn to_config(&self) -> Result<ScanConfig, String> {
        if self.timeout_ms == 0 {
            return Err(i18n::tr("gui_prefs_err_timeout_zero"));
        }
        if self.threads < MIN_THREADS || self.threads > MAX_THREADS {
            return Err(i18n::tr_args(
                "gui_prefs_err_threads_range",
                &[
                    ("min", &MIN_THREADS.to_string()),
                    ("max", &MAX_THREADS.to_string()),
                    ("value", &self.threads.to_string()),
                ],
            ));
        }
        self.validate_retries()?;
        // T9.5-F: the port error is wrapped in a translated sentence
        // that names the Ports field; the core detail goes in {detail}.
        let ports = ports_spec::parse_ports(&self.ports_text).map_err(|e| {
            i18n::tr_args(
                "gui_prefs_err_ports",
                &[("detail", &i18n::describe_port_error(&e))],
            )
        })?;
        let probe_ports = self.probe_ports_for()?;
        // T9.9-A: a non-empty ARP file text becomes `ScanConfig::arp_file`;
        // an empty (or spaces-only) text leaves it as None (system table).
        // The file is NOT checked for existence here.
        // T9.9-E: a leading "~" is expanded to the home directory; the
        // stored preference text keeps the tilde as the user wrote it.
        let arp_file = self.arp_file_text.trim();
        let arp_file = if arp_file.is_empty() {
            None
        } else {
            Some(PathBuf::from(expand_home(
                arp_file,
                home_dir_from_env().as_deref(),
            )))
        };
        Ok(ScanConfig {
            max_concurrency: self.threads,
            timeout_ms: self.timeout_ms,
            ports,
            tcp_probe: self.tcp_probe,
            probe_ports,
            retries: self.retries,
            retry_timeout_ms: self.retry_timeout_ms,
            arp_detect: self.arp_detect,
            arp_file,
            ..ScanConfig::default()
        })
    }

    /// Validazione dei tentativi extra: `retries` tra `MIN_RETRIES` e
    /// `MAX_RETRIES` e `retry_timeout_ms` tra `MIN_RETRY_TIMEOUT_MS` e
    /// `MAX_RETRY_TIMEOUT_MS`, con errore tradotto (T7.7) fuori
    /// intervallo.
    fn validate_retries(&self) -> Result<(), String> {
        if self.retries > MAX_RETRIES {
            return Err(i18n::tr_args(
                "gui_prefs_err_retries_range",
                &[
                    ("min", &MIN_RETRIES.to_string()),
                    ("max", &MAX_RETRIES.to_string()),
                    ("value", &self.retries.to_string()),
                ],
            ));
        }
        if self.retry_timeout_ms < MIN_RETRY_TIMEOUT_MS
            || self.retry_timeout_ms > MAX_RETRY_TIMEOUT_MS
        {
            return Err(i18n::tr_args(
                "gui_prefs_err_retry_timeout_range",
                &[
                    ("min", &MIN_RETRY_TIMEOUT_MS.to_string()),
                    ("max", &MAX_RETRY_TIMEOUT_MS.to_string()),
                    ("value", &self.retry_timeout_ms.to_string()),
                ],
            ));
        }
        Ok(())
    }

    /// Porte di rilevamento per `to_config`: con `tcp_probe` attivo il testo
    /// deve contenere almeno una porta valida; con `tcp_probe` false le porte
    /// non vengono validate e restano quelle predefinite del core.
    fn probe_ports_for(&self) -> Result<Vec<u16>, String> {
        if !self.tcp_probe {
            return Ok(ScanConfig::default().probe_ports);
        }
        match ports_spec::parse_ports(&self.probe_ports_text) {
            Ok(p) => Ok(p),
            Err(ports_spec::PortParseError::Empty) => {
                Err(i18n::tr("gui_prefs_err_probe_ports_empty"))
            }
            // T9.5-F: other errors are wrapped in a translated sentence
            // that names the Detection ports field; the core detail goes
            // in {detail}.
            Err(e) => Err(i18n::tr_args(
                "gui_prefs_err_probe_ports",
                &[("detail", &i18n::describe_port_error(&e))],
            )),
        }
    }

    /// Validates the ARP table file path (T9.9-B1), called when the user
    /// presses "Apply" in the Preferences dialog. An empty or spaces-only
    /// text is valid (the system table is used). Otherwise the trimmed
    /// text must be an existing regular file; only the metadata is
    /// checked, the file is never opened or read. The "-" stdin marker is
    /// not special in the GUI: it is an ordinary path that does not
    /// exist, so it fails like any other missing file.
    pub fn validate_arp_file(&self) -> Result<(), String> {
        let path = self.arp_file_text.trim();
        if path.is_empty() {
            return Ok(());
        }
        // T9.9-E: the existence check uses the expanded path, but the
        // error message keeps the path as the user wrote it.
        let expanded = expand_home(path, home_dir_from_env().as_deref());
        let is_file = std::fs::metadata(&expanded).map(|m| m.is_file());
        match is_file {
            Ok(true) => Ok(()),
            _ => Err(i18n::tr_args(
                "gui_prefs_err_arp_file_missing",
                &[("path", path)],
            )),
        }
    }
}

/// T9.9-E: expands a leading "~" in `path` to the home directory
/// `home`. Pure function: the caller passes the home directory.
/// Rules:
/// - `path == "~"` and home is Some(non-empty) -> home;
/// - `path` starts with "~/" (or "~\\" on Windows) and home is
///   Some(non-empty) -> home + separator + the rest, without a
///   doubled separator (a trailing separator on home is not
///   repeated);
/// - any other case (no tilde, "~user/...", home None or empty) ->
///   `path` unchanged.
pub(crate) fn expand_home(path: &str, home: Option<&str>) -> String {
    let Some(home) = home.filter(|h| !h.is_empty()) else {
        return path.to_string();
    };
    if path == "~" {
        return home.to_string();
    }
    // Drop trailing separators from home to avoid doubling them.
    let home_trimmed = home.trim_end_matches(['/', '\\']);
    if let Some(rest) = path.strip_prefix("~/") {
        return format!("{home_trimmed}/{rest}");
    }
    if let Some(rest) = path.strip_prefix("~\\") {
        return format!("{home_trimmed}\\{rest}");
    }
    path.to_string()
}

/// T9.9-E: home directory from the environment: `HOME` (macOS/Linux),
/// falling back to `USERPROFILE` (Windows). None when neither is set.
fn home_dir_from_env() -> Option<String> {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()
}

/// Elenco di porte unito da virgole (testo per il campo delle preferenze).
pub(crate) fn ports_to_text(ports: &[u16]) -> String {
    ports
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<String>>()
        .join(",")
}

impl Default for Preferences {
    /// Valori predefiniti delle preferenze: timeout 1000 ms, 200 thread,
    /// porte 22/80/443. I campi di rilevamento vengono da
    /// `ScanConfig::default()` (nessun valore duplicato a mano):
    /// `probe_ports_text` e l'elenco `probe_ports` unito da virgole.
    fn default() -> Self {
        let d = ScanConfig::default();
        Self {
            timeout_ms: 1000,
            threads: 200,
            ports_text: "22,80,443".to_string(),
            tcp_probe: d.tcp_probe,
            probe_ports_text: ports_to_text(&d.probe_ports),
            retries: d.retries,
            retry_timeout_ms: d.retry_timeout_ms,
            arp_detect: d.arp_detect,
            // T9.9-A: empty by default (use the system ARP table).
            arp_file_text: String::new(),
        }
    }
}

pub struct AppState {
    pub phase: ScanPhase,
    pub rows: Vec<HostResult>,
    pub done: usize,
    pub total: usize,
    pub sort: Option<(Column, SortDir)>,
    pub only_alive: bool,
    pub text_filter: String,
    pub visible_columns: Vec<Column>,
    pub status_message: String,
    /// Severity of `status_message` (T9.3b): drives the colored dot in
    /// the status bar. Kept next to the message, which stays a plain
    /// `String` (existing code and tests read it directly).
    pub status_severity: StatusSeverity,
    view: Vec<usize>,
    dirty: bool,
    /// Saved column widths (T9.7-C1), keyed by `Column::name()`. Pure
    /// in-memory state: loading and saving the settings file happen
    /// elsewhere; only finite, positive widths are stored here.
    column_widths: BTreeMap<String, f32>,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            phase: ScanPhase::Idle,
            rows: Vec::new(),
            done: 0,
            total: 0,
            sort: None,
            only_alive: false,
            text_filter: String::new(),
            // Tutte le colonne tranne Banner: nascosta di default finche
            // l'utente non la attiva dal menu "Colonne".
            visible_columns: ALL_COLUMNS
                .iter()
                .copied()
                .filter(|c| *c != Column::Banner)
                .collect(),
            status_message: String::new(),
            status_severity: StatusSeverity::Info,
            view: Vec::new(),
            dirty: false,
            // Column widths (T9.7-C1): empty until the user resizes a
            // column or the settings file is loaded.
            column_widths: BTreeMap::new(),
        }
    }
    /// Svuota risultati e contatori e passa a Running.
    pub fn begin_scan(&mut self) {
        self.rows.clear();
        self.view.clear();
        self.dirty = true;
        self.done = 0;
        self.total = 0;
        self.phase = ScanPhase::Running;
        self.status_message.clear();
        // A new scan starts from a clean status bar (T9.3b).
        self.status_severity = StatusSeverity::Info;
    }
    /// Sets the status bar message and its severity (T9.3b). The message
    /// replaces any previous one; the severity is stored alongside it so
    /// the status bar can draw the colored dot.
    pub fn set_status(&mut self, severity: StatusSeverity, message: String) {
        self.status_severity = severity;
        self.status_message = message;
    }
    /// Shows the "no MAC found" hint in the status bar when
    /// `arp_hint_needed` is true (T9.9-C1): the message is merged with
    /// any existing one (" | ") and the severity is raised to at least
    /// Warning (same schema as `ScanEvent::Finished` with
    /// `error_summary_message`). Does not change `phase` or `rows`.
    pub fn apply_arp_hint(&mut self, arp_file_set: bool, is_macos: bool) {
        if arp_hint_needed(&self.rows, arp_file_set, is_macos) {
            self.status_message =
                merge_status(&self.status_message, &i18n::tr("gui_status_arp_hint"));
            self.status_severity = self.status_severity.max(StatusSeverity::Warning);
        }
    }
    /// Aggiorna lo stato con un evento dello scanner.
    pub fn apply_event(&mut self, ev: ScanEvent) {
        match ev {
            ScanEvent::HostDone(r) => {
                self.rows.push(r);
                self.dirty = true;
            }
            ScanEvent::Progress { done, total } => {
                self.done = done;
                self.total = total;
            }
            // Da Stopping si passa comunque a Finished. All'arrivo di
            // Finished il riepilogo degli host con errori di risorse viene
            // SEMPRE mostrato quando ci sono errori: se status_message
            // contiene gia un testo (ad esempio l'avviso di concorrenza
            // ridotta) i due testi vengono uniti su una sola riga con " | ".
            ScanEvent::Finished => {
                self.phase = ScanPhase::Finished;
                if let Some(summary) = error_summary_message(&self.rows) {
                    self.status_message = merge_status(&self.status_message, &summary);
                    // Resource errors are at least a warning; an existing
                    // Error severity is kept (max keeps the higher one,
                    // T9.3b). The message text is merged as before.
                    self.status_severity = self.status_severity.max(StatusSeverity::Warning);
                }
            }
            ScanEvent::HostStarted(_) => {}
        }
    }
    /// Indici delle righe visibili (filtrate e ordinate); ricalcola solo se dirty.
    pub fn view(&mut self) -> &[usize] {
        if self.dirty {
            self.rebuild_view();
        }
        &self.view
    }
    /// Ricalcola gli indici visibili applicando filtri e ordinamento (stabile).
    fn rebuild_view(&mut self) {
        let filter = self.text_filter.trim().to_ascii_lowercase();
        let mut idx: Vec<usize> = (0..self.rows.len())
            .filter(|&i| {
                let r = &self.rows[i];
                (!self.only_alive || r.is_alive())
                    && (filter.is_empty()
                        || r.ip.to_string().to_ascii_lowercase().contains(&filter)
                        || hostname_of(r).to_ascii_lowercase().contains(&filter))
            })
            .collect();
        if let Some((col, dir)) = self.sort {
            idx.sort_by(|&i, &j| compare_rows(&self.rows[i], &self.rows[j], col, dir));
        } else {
            // T9.8: default order when the user picked no sort column:
            // alive hosts first, then dead ones; inside each group,
            // ascending IP (numeric octets). `sort` stays None, so the
            // header shows no arrow.
            idx.sort_by(|&i, &j| default_order(&self.rows[i], &self.rows[j]));
        }
        self.view = idx;
        self.dirty = false;
    }
    /// Clic sull'intestazione: stessa colonna -> alterna Asc/Desc; colonna diversa -> Asc.
    pub fn toggle_sort(&mut self, col: Column) {
        self.sort = match self.sort {
            Some((c, SortDir::Asc)) if c == col => Some((col, SortDir::Desc)),
            Some((c, SortDir::Desc)) if c == col => Some((col, SortDir::Asc)),
            _ => Some((col, SortDir::Asc)),
        };
        self.dirty = true;
    }
    pub fn set_only_alive(&mut self, v: bool) {
        self.only_alive = v;
        self.dirty = true;
    }
    pub fn set_text_filter(&mut self, s: String) {
        self.text_filter = s;
        self.dirty = true;
    }
    /// Mostra o nasconde una colonna in `visible_columns`, mantenendo
    /// l'ordine canonico (Ip, Stato, RTT, Hostname, Porte, MAC, Vendor,
    /// Banner). Almeno una colonna resta sempre visibile: nascondere
    /// l'ultima e un no-op.
    pub fn toggle_column(&mut self, col: Column) {
        if let Some(pos) = self.visible_columns.iter().position(|&c| c == col) {
            if self.visible_columns.len() > 1 {
                self.visible_columns.remove(pos);
            }
        } else {
            self.visible_columns.push(col);
        }
        self.visible_columns.sort_by_key(|c| {
            ALL_COLUMNS
                .iter()
                .position(|&a| a == *c)
                .unwrap_or(usize::MAX)
        });
    }
    /// Saved width of a column, if any (T9.7-C1). The map is keyed by
    /// `Column::name()`, the stable identifier used in the settings file.
    pub fn column_width(&self, col: Column) -> Option<f32> {
        self.column_widths.get(col.name()).copied()
    }
    /// Stores the width of a column (T9.7-C1). Only finite, positive
    /// values are saved; NaN, infinite, zero and negative widths are
    /// ignored (the previous value, if any, stays unchanged).
    pub fn set_column_width(&mut self, col: Column, width: f32) {
        if width.is_finite() && width > 0.0 {
            self.column_widths.insert(col.name().to_string(), width);
        }
    }
    /// Removes the saved width of a column (T9.7-C1); a no-op when the
    /// column has no saved width.
    pub fn clear_column_width(&mut self, col: Column) {
        self.column_widths.remove(col.name());
    }
    /// Replaces the whole width map (T9.7-C1); used when the settings
    /// file is loaded.
    pub fn set_column_widths(&mut self, widths: BTreeMap<String, f32>) {
        self.column_widths = widths;
    }
    /// The current width map, for saving to the settings file
    /// (T9.7-C1). Keyed by `Column::name()`.
    pub fn column_widths(&self) -> &BTreeMap<String, f32> {
        &self.column_widths
    }
}

/// Estrae il valore RTT (in ms) se il fetcher "ping" ha riportato Alive.
fn rtt_of(r: &HostResult) -> Option<u32> {
    match r.values.get("ping") {
        Some(FetchValue::Alive { rtt_ms }) => Some(*rtt_ms),
        _ => None,
    }
}

/// True se il fetcher "ping" ha riportato un errore.
fn ping_error(r: &HostResult) -> bool {
    matches!(r.values.get("ping"), Some(FetchValue::Error(_)))
}

/// Conta gli host in cui almeno un valore e `FetchValue::Error`. E una
/// funzione pura: non modifica i risultati e non dipende da I/O.
pub fn error_count(results: &[HostResult]) -> usize {
    results
        .iter()
        .filter(|r| r.values.values().any(|v| matches!(v, FetchValue::Error(_))))
        .count()
}

/// Messaggio di riepilogo per gli host con errori di risorse (GUI); `None`
/// se nessun host e in errore (il messaggio non viene mostrato). Il testo
/// e tradotto nella lingua in uso (T7.5, chiave `gui_error_summary`).
pub fn error_summary_message(results: &[HostResult]) -> Option<String> {
    let count = error_count(results);
    if count == 0 {
        None
    } else {
        Some(i18n::tr_args(
            "gui_error_summary",
            &[("count", &count.to_string())],
        ))
    }
}

/// Avviso di concorrenza ridotta per il limite di file aperti (GUI); `None`
/// se `effective` non e inferiore a `threads` (nessun avviso necessario).
/// Il testo e tradotto nella lingua in uso (T7.5, chiave
/// `gui_concurrency_warning`).
pub fn concurrency_warning(threads: usize, effective: usize) -> Option<String> {
    if effective < threads {
        Some(i18n::tr_args(
            "gui_concurrency_warning",
            &[
                ("threads", &threads.to_string()),
                ("effective", &effective.to_string()),
            ],
        ))
    } else {
        None
    }
}

/// Unisce il testo gia presente nella barra di stato con il riepilogo degli
/// host non verificati: se `existing` e vuoto restituisce solo `summary`, se
/// `summary` e vuoto restituisce `existing`, altrimenti i due testi su una
/// sola riga separati da " | ". Funzione pura, senza effetti collaterali.
fn merge_status(existing: &str, summary: &str) -> String {
    if existing.is_empty() {
        summary.to_string()
    } else if summary.is_empty() {
        existing.to_string()
    } else {
        format!("{existing} | {summary}")
    }
}

/// T9.9-C1: true when the "no MAC found" hint should be shown: macOS,
/// no ARP file configured, at least one alive host, and no alive host
/// has a non-empty "mac" text value. Pure function, no side effects.
fn arp_hint_needed(rows: &[HostResult], arp_file_set: bool, is_macos: bool) -> bool {
    if !is_macos || arp_file_set {
        return false;
    }
    let alive: Vec<&HostResult> = rows.iter().filter(|r| r.is_alive()).collect();
    if alive.is_empty() {
        return false;
    }
    !alive
        .iter()
        .any(|r| text_of(r, "mac").is_some_and(|t| !t.is_empty()))
}

/// Porte aperte riportate dal fetcher "ports" (vuoto se assente).
fn open_ports_of(r: &HostResult) -> Vec<u16> {
    match r.values.get("ports") {
        Some(FetchValue::OpenPorts(v)) => v.clone(),
        _ => Vec::new(),
    }
}

/// Hostname risolto, o stringa vuota se assente.
fn hostname_of(r: &HostResult) -> &str {
    match r.values.get("hostname") {
        Some(FetchValue::Hostname(Some(h))) => h.as_str(),
        _ => "",
    }
}

/// Valore di testo riportato dal fetcher con la chiave indicata: `Some`
/// solo per `FetchValue::Text`; `None` se la chiave manca, il valore e
/// `NotAvailable` o `Error`.
fn text_of(r: &HostResult, key: &str) -> Option<String> {
    match r.values.get(key) {
        Some(FetchValue::Text(t)) => Some(t.clone()),
        _ => None,
    }
}

/// Testo per una colonna di tipo testuale (mac, vendor, banner): il
/// contenuto di `FetchValue::Text`, oppure "-" se il dato manca.
fn text_cell(r: &HostResult, key: &str) -> String {
    match text_of(r, key) {
        Some(t) => t,
        None => "-".to_string(),
    }
}

/// Applica la direzione all'ordinamento (Desc inverte il confronto).
fn apply_dir(ord: Ordering, dir: SortDir) -> Ordering {
    match dir {
        SortDir::Asc => ord,
        SortDir::Desc => ord.reverse(),
    }
}

/// Confronto numerico tra due indirizzi, per ottetti (niente ordinamento lessicale).
fn cmp_ip(a: &IpAddr, b: &IpAddr) -> Ordering {
    match (a, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x.octets().cmp(&y.octets()),
        (IpAddr::V6(x), IpAddr::V6(y)) => x.octets().cmp(&y.octets()),
        (IpAddr::V4(_), IpAddr::V6(_)) => Ordering::Less,
        (IpAddr::V6(_), IpAddr::V4(_)) => Ordering::Greater,
    }
}

/// Confronto alfabetico case-insensitive tra due testi opzionali: i dati
/// mancanti restano in fondo in entrambe le direzioni (come per Rtt).
fn cmp_text(a: Option<String>, b: Option<String>, dir: SortDir) -> Ordering {
    match (a, b) {
        (Some(x), Some(y)) => apply_dir(x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase()), dir),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

/// Confronta due righe secondo colonna e direzione.
/// Nota: per Rtt i morti restano in fondo in entrambe le direzioni; per
/// Status in Asc i vivi vengono prima; per Mac, Vendor e Banner i dati
/// mancanti restano in fondo in entrambe le direzioni.
fn compare_rows(a: &HostResult, b: &HostResult, col: Column, dir: SortDir) -> Ordering {
    match col {
        // Ordine numerico per ottetti: 10.0.0.2 prima di 10.0.0.10.
        Column::Ip => apply_dir(cmp_ip(&a.ip, &b.ip), dir),
        Column::Status => apply_dir(b.is_alive().cmp(&a.is_alive()), dir),
        Column::Rtt => match (rtt_of(a), rtt_of(b)) {
            (Some(x), Some(y)) => apply_dir(x.cmp(&y), dir),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        },
        Column::Hostname => apply_dir(
            hostname_of(a)
                .to_ascii_lowercase()
                .cmp(&hostname_of(b).to_ascii_lowercase()),
            dir,
        ),
        Column::Ports => apply_dir(open_ports_of(a).len().cmp(&open_ports_of(b).len()), dir),
        Column::Mac => cmp_text(text_of(a, "mac"), text_of(b, "mac"), dir),
        Column::Vendor => cmp_text(text_of(a, "vendor"), text_of(b, "vendor"), dir),
        Column::Banner => cmp_text(text_of(a, "banner"), text_of(b, "banner"), dir),
    }
}

/// Default row order when no sort column is chosen (T9.8): alive hosts
/// first, then dead ones; inside each group, ascending IP (numeric
/// octets, via `cmp_ip`). Pure function, no side effects.
fn default_order(a: &HostResult, b: &HostResult) -> Ordering {
    b.is_alive()
        .cmp(&a.is_alive())
        .then_with(|| cmp_ip(&a.ip, &b.ip))
}

/// Compone la stringa di target dai due campi: "a" + "b" -> "a-b"; solo "a" -> "a"
/// (cosi accetta anche CIDR e liste scritti nel primo campo).
pub fn build_target_string(start: &str, end: &str) -> String {
    let start = start.trim();
    let end = end.trim();
    if end.is_empty() {
        start.to_string()
    } else {
        format!("{start}-{end}")
    }
}

/// Kind of status shown in the Status column (T9.4b-B): pure logic,
/// no drawing. `Alive` when the host answered, `Error` when the ping
/// probe failed with a resource error, `Dead` otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    /// The host is alive.
    Alive,
    /// The host did not answer and the ping probe reported no error.
    Dead,
    /// The ping probe failed (e.g. resource errors).
    Error,
}

/// Classifies a host result for the Status column: `Alive` if the host
/// is alive, otherwise `Error` if the ping probe failed, otherwise
/// `Dead`. Same logic the Status cell used to inline.
pub fn status_kind(r: &HostResult) -> StatusKind {
    if r.is_alive() {
        StatusKind::Alive
    } else if ping_error(r) {
        StatusKind::Error
    } else {
        StatusKind::Dead
    }
}

/// Testo della cella per una colonna ("-" se il dato manca).
pub fn cell_text(r: &HostResult, col: Column) -> String {
    match col {
        Column::Ip => r.ip.to_string(),
        Column::Status => {
            // Stati tradotti (T7.6): l'ordinamento per questa colonna usa
            // pero i dati (`is_alive`), non questo testo (vedi compare_rows).
            match status_kind(r) {
                StatusKind::Alive => i18n::tr("gui_status_alive"),
                StatusKind::Error => i18n::tr("gui_status_error"),
                StatusKind::Dead => i18n::tr("gui_status_dead"),
            }
        }
        Column::Rtt => match rtt_of(r) {
            Some(ms) => format!("{ms} ms"),
            None => "-".to_string(),
        },
        Column::Hostname => {
            let h = hostname_of(r);
            if h.is_empty() {
                "-".to_string()
            } else {
                h.to_string()
            }
        }
        Column::Ports => {
            let ports = open_ports_of(r);
            if ports.is_empty() {
                "-".to_string()
            } else {
                ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<String>>()
                    .join(",")
            }
        }
        Column::Mac => text_cell(r, "mac"),
        // Solo la colonna Vendor traduce i valori neutri noti (T7.2):
        // la traduzione e solo per la visualizzazione.
        Column::Vendor => i18n::localize_value(&text_cell(r, "vendor")).into_owned(),
        Column::Banner => text_cell(r, "banner"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Costruisce un HostResult di prova: ping Alive/Dead, hostname e porte opzionali.
    fn host(ip: &str, rtt: Option<u32>, hostname: Option<&str>, ports: Vec<u16>) -> HostResult {
        let mut values = BTreeMap::new();
        values.insert(
            "ping".to_string(),
            match rtt {
                Some(ms) => FetchValue::Alive { rtt_ms: ms },
                None => FetchValue::Dead,
            },
        );
        if let Some(h) = hostname {
            values.insert(
                "hostname".to_string(),
                FetchValue::Hostname(Some(h.to_string())),
            );
        }
        values.insert("ports".to_string(), FetchValue::OpenPorts(ports));
        HostResult {
            ip: ip.parse::<IpAddr>().unwrap(),
            values,
        }
    }

    /// Host con ping vivo e valori di testo (mac, vendor, banner) opzionali.
    fn host_con_testi(
        ip: &str,
        mac: Option<&str>,
        vendor: Option<&str>,
        banner: Option<&str>,
    ) -> HostResult {
        let mut values = BTreeMap::new();
        values.insert("ping".to_string(), FetchValue::Alive { rtt_ms: 1 });
        if let Some(m) = mac {
            values.insert("mac".to_string(), FetchValue::Text(m.to_string()));
        }
        if let Some(v) = vendor {
            values.insert("vendor".to_string(), FetchValue::Text(v.to_string()));
        }
        if let Some(b) = banner {
            values.insert("banner".to_string(), FetchValue::Text(b.to_string()));
        }
        HostResult {
            ip: ip.parse::<IpAddr>().unwrap(),
            values,
        }
    }

    /// Stato con le righe gia caricate tramite HostDone.
    fn state_with(rows: Vec<HostResult>) -> AppState {
        let mut s = AppState::new();
        for r in rows {
            s.apply_event(ScanEvent::HostDone(r));
        }
        s
    }

    /// Host con ping in errore (errore di risorse, es. `i18n::ERROR_FD_EXHAUSTED`).
    fn error_host(ip: &str) -> HostResult {
        let mut values = BTreeMap::new();
        values.insert(
            "ping".to_string(),
            FetchValue::Error(i18n::ERROR_FD_EXHAUSTED.to_string()),
        );
        HostResult {
            ip: ip.parse().unwrap(),
            values,
        }
    }

    #[test]
    fn sort_ip_numerico_non_alfabetico() {
        let mut s = state_with(vec![
            host("10.0.0.10", Some(1), None, vec![]),
            host("10.0.0.2", Some(2), None, vec![]),
            host("10.0.0.1", Some(3), None, vec![]),
        ]);
        s.toggle_sort(Column::Ip);
        assert_eq!(s.view().to_vec(), vec![2, 1, 0]);
        s.toggle_sort(Column::Ip);
        assert_eq!(s.view().to_vec(), vec![0, 1, 2]);
    }

    #[test]
    fn filtro_only_alive() {
        let mut s = state_with(vec![
            host("10.0.0.1", Some(1), None, vec![]),
            host("10.0.0.2", None, None, vec![]),
            host("10.0.0.3", Some(5), None, vec![]),
        ]);
        // T9.8: the default order puts alive hosts first, so this filter
        // test uses an explicit IP sort to keep the arrival order.
        s.toggle_sort(Column::Ip);
        s.set_only_alive(true);
        assert_eq!(s.view().to_vec(), vec![0, 2]);
        s.set_only_alive(false);
        assert_eq!(s.view().to_vec(), vec![0, 1, 2]);
    }

    #[test]
    fn filtro_testo_case_insensitive_su_ip_e_hostname() {
        let mut s = state_with(vec![
            host("192.168.1.5", Some(1), Some("RouterLAN"), vec![]),
            host("192.168.1.9", Some(2), Some("server"), vec![]),
        ]);
        s.set_text_filter("routerlan".into());
        assert_eq!(s.view().to_vec(), vec![0]);
        s.set_text_filter("192.168.1.9".into());
        assert_eq!(s.view().to_vec(), vec![1]);
        s.set_text_filter("".into());
        assert_eq!(s.view().to_vec(), vec![0, 1]);
    }

    #[test]
    fn toggle_sort_stessa_colonna_alternna_colonna_diversa_va_ad_asc() {
        let mut s = AppState::new();
        assert_eq!(s.sort, None);
        s.toggle_sort(Column::Ip);
        assert_eq!(s.sort, Some((Column::Ip, SortDir::Asc)));
        s.toggle_sort(Column::Ip);
        assert_eq!(s.sort, Some((Column::Ip, SortDir::Desc)));
        s.toggle_sort(Column::Ip);
        assert_eq!(s.sort, Some((Column::Ip, SortDir::Asc)));
        s.toggle_sort(Column::Ports);
        assert_eq!(s.sort, Some((Column::Ports, SortDir::Asc)));
    }

    #[test]
    fn view_non_ricalcola_se_non_dirty() {
        let mut s = state_with(vec![host("10.0.0.1", Some(1), None, vec![])]);
        assert_eq!(s.view().to_vec(), vec![0]);
        // modifica diretta dei campi: non deve attivare il ricalcolo
        s.rows.push(host("10.0.0.2", Some(2), None, vec![]));
        assert_eq!(s.view().to_vec(), vec![0]);
        // dopo un evento lo stato diventa dirty e la view si aggiorna
        s.apply_event(ScanEvent::HostDone(host("10.0.0.3", Some(3), None, vec![])));
        assert_eq!(s.view().to_vec(), vec![0, 1, 2]);
    }

    #[test]
    fn ordinamento_rtt_numerico_con_morti_in_fondo() {
        let mut s = state_with(vec![
            host("10.0.0.1", Some(100), None, vec![]),
            host("10.0.0.2", None, None, vec![]),
            host("10.0.0.3", Some(5), None, vec![]),
        ]);
        s.toggle_sort(Column::Rtt);
        assert_eq!(s.view().to_vec(), vec![2, 0, 1]);
        s.toggle_sort(Column::Rtt);
        assert_eq!(s.view().to_vec(), vec![0, 2, 1]);
    }

    #[test]
    fn ordinamento_per_numero_porte_aperte() {
        let mut s = state_with(vec![
            host("10.0.0.1", Some(1), None, vec![22, 80]),
            host("10.0.0.2", Some(2), None, vec![22]),
            host("10.0.0.3", Some(3), None, vec![22, 80, 443]),
        ]);
        s.toggle_sort(Column::Ports);
        assert_eq!(s.view().to_vec(), vec![1, 0, 2]);
    }

    #[test]
    fn ordinamento_status_vivo_prima_in_asc() {
        let mut s = state_with(vec![
            host("10.0.0.1", None, None, vec![]),
            host("10.0.0.2", Some(1), None, vec![]),
        ]);
        s.toggle_sort(Column::Status);
        assert_eq!(s.view().to_vec(), vec![1, 0]);
    }

    /// T9.8: with no sort column, alive hosts come first (ascending IP),
    /// then dead ones (ascending IP), regardless of arrival order.
    #[test]
    fn default_order_puts_alive_hosts_first_then_ip_ascending() {
        let mut s = state_with(vec![
            host("10.0.0.10", Some(1), None, vec![]), // alive, high IP
            host("10.0.0.2", None, None, vec![]),     // dead
            host("10.0.0.20", Some(2), None, vec![]), // alive
            host("10.0.0.1", None, None, vec![]),     // dead, low IP
        ]);
        // Alive: 10.0.0.10 (idx 0) then 10.0.0.20 (idx 2);
        // dead: 10.0.0.1 (idx 3) then 10.0.0.2 (idx 1).
        assert_eq!(s.view().to_vec(), vec![0, 2, 3, 1]);
    }

    /// T9.8: the default order does not set the `sort` field, so the
    /// header shows no arrow.
    #[test]
    fn default_order_does_not_set_sort_field() {
        let mut s = state_with(vec![
            host("10.0.0.2", None, None, vec![]),
            host("10.0.0.1", Some(1), None, vec![]),
        ]);
        let _ = s.view();
        assert_eq!(s.sort, None);
    }

    /// T9.8: an explicit sort overrides the default order: with
    /// Column::Ip the rows follow the IP alone, alive and dead mixed.
    #[test]
    fn explicit_sort_overrides_default_order() {
        let mut s = state_with(vec![
            host("10.0.0.10", Some(1), None, vec![]),
            host("10.0.0.2", None, None, vec![]),
        ]);
        s.toggle_sort(Column::Ip);
        // Pure IP order: 10.0.0.2 (idx 1) before 10.0.0.10 (idx 0).
        assert_eq!(s.view().to_vec(), vec![1, 0]);
    }

    /// T9.8: the view updates as hosts arrive: a late alive host with a
    /// high IP jumps ahead of an earlier dead host with a low IP.
    #[test]
    fn default_order_updates_as_hosts_arrive() {
        let mut s = AppState::new();
        s.apply_event(ScanEvent::HostDone(host("10.0.0.1", None, None, vec![])));
        assert_eq!(s.view().to_vec(), vec![0]);
        s.apply_event(ScanEvent::HostDone(host("10.0.0.9", Some(1), None, vec![])));
        // The alive host (idx 1) comes first even though it arrived later.
        assert_eq!(s.view().to_vec(), vec![1, 0]);
    }

    #[test]
    fn to_config_valido() {
        let p = Preferences {
            timeout_ms: 500,
            threads: 50,
            ports_text: "22, 80, 8000-8002".into(),
            ..Preferences::default()
        };
        let cfg = p.to_config().unwrap();
        assert_eq!(cfg.timeout_ms, 500);
        assert_eq!(cfg.max_concurrency, 50);
        assert_eq!(cfg.ports, vec![22, 80, 8000, 8001, 8002]);
        assert!(cfg.skip_dead_hosts);
        // Porte duplicate: non sono piu un errore, il core le deduplica.
        let p = Preferences {
            timeout_ms: 500,
            threads: 50,
            ports_text: "22,22".into(),
            ..Preferences::default()
        };
        assert_eq!(p.to_config().unwrap().ports, vec![22]);
        let p = Preferences {
            timeout_ms: 500,
            threads: 50,
            ports_text: "8000-8010,8001".into(),
            ..Preferences::default()
        };
        assert_eq!(
            p.to_config().unwrap().ports,
            (8000..=8010).collect::<Vec<u16>>()
        );
    }

    #[test]
    fn to_config_non_valido() {
        let base = Preferences {
            timeout_ms: 500,
            threads: 50,
            ports_text: "22".into(),
            ..Preferences::default()
        };
        let mut p = base.clone();
        p.timeout_ms = 0;
        assert!(p.to_config().is_err());
        let mut p = base.clone();
        p.threads = 0;
        assert!(p.to_config().is_err());
        let mut p = base.clone();
        p.threads = 5001;
        assert!(p.to_config().is_err());
        for bad in ["0", "65536", "abc", "80-22", "", "22,"] {
            let mut p = base.clone();
            p.ports_text = bad.into();
            assert!(p.to_config().is_err(), "atteso errore per {bad:?}");
        }
    }

    #[test]
    fn to_config_default_coincide_con_i_default_del_core() {
        let cfg = Preferences::default().to_config().expect("valido");
        let d = ScanConfig::default();
        assert_eq!(cfg.tcp_probe, d.tcp_probe);
        // parse_ports ordina le porte: il confronto e sugli stessi elementi.
        let mut expected = d.probe_ports.clone();
        expected.sort_unstable();
        assert_eq!(cfg.probe_ports, expected);
        assert_eq!(cfg.retries, d.retries);
        assert_eq!(cfg.retry_timeout_ms, d.retry_timeout_ms);
        assert_eq!(cfg.arp_detect, d.arp_detect);
    }

    #[test]
    fn to_config_valori_personalizzati_arrivano_in_scan_config() {
        let p = Preferences {
            timeout_ms: 500,
            threads: 50,
            ports_text: "80,443".into(),
            tcp_probe: false,
            probe_ports_text: String::new(),
            retries: 0,
            retry_timeout_ms: 500,
            arp_detect: false,
            arp_file_text: String::new(),
        };
        let cfg = p.to_config().expect("valido");
        assert_eq!(cfg.ports, vec![80, 443]);
        assert!(!cfg.tcp_probe);
        // Con tcp_probe false le porte di rilevamento non vengono validate:
        // restano quelle predefinite del core.
        assert_eq!(cfg.probe_ports, ScanConfig::default().probe_ports);
        assert_eq!(cfg.retries, 0);
        assert_eq!(cfg.retry_timeout_ms, 500);
        assert!(!cfg.arp_detect);
    }

    #[test]
    fn to_config_con_tcp_probe_usa_le_porte_di_rilevamento_scritte() {
        let p = Preferences {
            tcp_probe: true,
            probe_ports_text: "80,443".into(),
            ..Preferences::default()
        };
        let cfg = p.to_config().expect("valido");
        assert!(cfg.tcp_probe);
        assert_eq!(cfg.probe_ports, vec![80, 443]);
    }

    /// T9.9-A: default preferences have an empty ARP file text and
    /// `to_config` leaves `arp_file` as None (system table).
    #[test]
    fn default_arp_file_text_is_empty_and_to_config_has_no_arp_file() {
        let p = Preferences::default();
        assert_eq!(p.arp_file_text, "");
        let cfg = p.to_config().expect("valido");
        assert_eq!(cfg.arp_file, None);
    }

    /// T9.9-A: a non-empty ARP file text becomes `ScanConfig::arp_file`
    /// (the file is not checked for existence).
    #[test]
    fn to_config_arp_file_text_becomes_arp_file() {
        let p = Preferences {
            arp_file_text: "/tmp/arp.txt".to_string(),
            ..Preferences::default()
        };
        let cfg = p.to_config().expect("valido");
        assert_eq!(cfg.arp_file, Some(PathBuf::from("/tmp/arp.txt")));
    }

    /// T9.9-A: surrounding spaces are trimmed from the ARP file text;
    /// a spaces-only text means no file (system table).
    #[test]
    fn to_config_arp_file_text_is_trimmed_and_spaces_only_is_none() {
        let p = Preferences {
            arp_file_text: "  /tmp/arp.txt  ".to_string(),
            ..Preferences::default()
        };
        let cfg = p.to_config().expect("valido");
        assert_eq!(cfg.arp_file, Some(PathBuf::from("/tmp/arp.txt")));
        let p = Preferences {
            arp_file_text: "   ".to_string(),
            ..Preferences::default()
        };
        let cfg = p.to_config().expect("valido");
        assert_eq!(cfg.arp_file, None);
    }

    /// Errori sui campi di rilevamento: il messaggio italiano e fissato
    /// per il solo thread di test (`with_language`, T7.7).
    #[test]
    fn to_config_error_sui_campi_di_rilevamento() {
        i18n::with_language("it", || {
            let base = Preferences::default();
            // retries fuori intervallo (11).
            let mut p = base.clone();
            p.retries = 11;
            assert!(p.to_config().is_err());
            // retry_timeout_ms 0.
            let mut p = base.clone();
            p.retry_timeout_ms = 0;
            assert!(p.to_config().is_err());
            // Porte di rilevamento vuote con tcp_probe attivo: errore con il
            // messaggio indicato dal task.
            let mut p = base.clone();
            p.probe_ports_text = String::new();
            let err = p.to_config().expect_err("atteso errore");
            assert!(
                err.contains("Indica almeno una porta di rilevamento"),
                "msg: {err}"
            );
            // Con tcp_probe false le porte vuote non sono un errore.
            let mut p = base.clone();
            p.tcp_probe = false;
            p.probe_ports_text = String::new();
            assert!(p.to_config().is_ok());
            // Estremi validi: retries 0 e 10, retry_timeout 1 e 600000.
            for (retries, timeout) in [(0, 1), (10, 600_000)] {
                let mut p = base.clone();
                p.retries = retries;
                p.retry_timeout_ms = timeout;
                assert!(p.to_config().is_ok());
            }
        });
    }

    /// Messaggi di validazione in inglese (T7.7): i segnaposto `{min}`,
    /// `{max}` e `{value}` sono riempiti dalle costanti del modulo, non
    /// scritti a mano nel testo.
    #[test]
    fn to_config_messaggi_di_validazione_in_inglese() {
        i18n::with_language("en", || {
            let p = Preferences {
                threads: 0,
                ..Preferences::default()
            };
            let err = p.to_config().expect_err("atteso errore");
            assert_eq!(
                err,
                format!(
                    "The number of threads must be between 1 and {} (current value: 0).",
                    MAX_THREADS
                )
            );
            let p = Preferences {
                retry_timeout_ms: 0,
                ..Preferences::default()
            };
            let err = p.to_config().expect_err("atteso errore");
            assert_eq!(
                err,
                format!(
                    "The retry timeout must be between 1 and {} milliseconds (current value: 0).",
                    MAX_RETRY_TIMEOUT_MS
                )
            );
        });
    }

    /// T9.5-F: an empty ports_text produces an error that names the
    /// Ports field and includes the core detail, in both languages.
    #[test]
    fn to_config_empty_ports_text_names_the_field() {
        i18n::with_language("en", || {
            let p = Preferences {
                ports_text: String::new(),
                ..Preferences::default()
            };
            let err = p.to_config().expect_err("expected error");
            assert!(err.contains("Invalid Ports field"), "msg: {err}");
            assert!(err.contains("port string is empty"), "msg: {err}");
        });
        i18n::with_language("it", || {
            let p = Preferences {
                ports_text: String::new(),
                ..Preferences::default()
            };
            let err = p.to_config().expect_err("expected error");
            assert!(err.contains("Campo Porte non valido"), "msg: {err}");
            assert!(err.contains("stringa porte vuota"), "msg: {err}");
        });
    }

    /// T9.5-F: ports_text "0" produces an error that names the Ports
    /// field and mentions the invalid value.
    #[test]
    fn to_config_zero_port_names_the_field() {
        i18n::with_language("en", || {
            let p = Preferences {
                ports_text: "0".to_string(),
                ..Preferences::default()
            };
            let err = p.to_config().expect_err("expected error");
            assert!(err.contains("Invalid Ports field"), "msg: {err}");
            assert!(err.contains('0'), "msg: {err}");
        });
    }

    /// T9.5-F: an invalid probe ports text with tcp_probe enabled
    /// produces an error that names the Detection ports field and
    /// includes the core detail.
    #[test]
    fn to_config_invalid_probe_ports_names_the_field() {
        i18n::with_language("en", || {
            let p = Preferences {
                tcp_probe: true,
                probe_ports_text: "abc".to_string(),
                ..Preferences::default()
            };
            let err = p.to_config().expect_err("expected error");
            assert!(err.contains("Invalid Detection ports field"), "msg: {err}");
            assert!(err.contains("abc"), "msg: {err}");
        });
    }

    /// T9.5-F: an empty probe ports text with tcp_probe enabled keeps
    /// the dedicated "empty" message (unchanged).
    #[test]
    fn to_config_empty_probe_ports_keeps_empty_message() {
        i18n::with_language("en", || {
            let p = Preferences {
                tcp_probe: true,
                probe_ports_text: String::new(),
                ..Preferences::default()
            };
            let err = p.to_config().expect_err("expected error");
            assert_eq!(err, i18n::tr("gui_prefs_err_probe_ports_empty"));
        });
    }

    #[test]
    fn build_target_string_trim_e_end_vuoto() {
        assert_eq!(
            build_target_string("10.0.0.1", "10.0.0.50"),
            "10.0.0.1-10.0.0.50"
        );
        assert_eq!(build_target_string("10.0.0.1", ""), "10.0.0.1");
        assert_eq!(build_target_string("  10.0.0.1  ", "   "), "10.0.0.1");
        assert_eq!(build_target_string("10.0.0.0/24", ""), "10.0.0.0/24");
    }

    /// La formattazione delle celle in italiano (T7.6): gli stati della
    /// colonna Stato sono tradotti, la lingua e fissata per il test.
    #[test]
    fn cell_text_formatta_i_campi() {
        i18n::with_language("it", || {
            let r = host("10.0.0.1", Some(12), Some("router"), vec![22, 80]);
            assert_eq!(cell_text(&r, Column::Ip), "10.0.0.1");
            assert_eq!(cell_text(&r, Column::Status), "vivo");
            assert_eq!(cell_text(&r, Column::Rtt), "12 ms");
            assert_eq!(cell_text(&r, Column::Hostname), "router");
            assert_eq!(cell_text(&r, Column::Ports), "22,80");
            let dead = host("10.0.0.2", None, None, vec![]);
            assert_eq!(cell_text(&dead, Column::Status), "morto");
            assert_eq!(cell_text(&dead, Column::Rtt), "-");
            assert_eq!(cell_text(&dead, Column::Hostname), "-");
            assert_eq!(cell_text(&dead, Column::Ports), "-");
        });
    }

    #[test]
    fn begin_scan_aziona_stato() {
        let mut s = state_with(vec![host("10.0.0.1", Some(1), None, vec![])]);
        s.apply_event(ScanEvent::Progress { done: 1, total: 5 });
        s.begin_scan();
        assert!(s.rows.is_empty());
        assert_eq!(s.done, 0);
        assert_eq!(s.total, 0);
        assert_eq!(s.phase, ScanPhase::Running);
        assert!(s.status_message.is_empty());
        assert!(s.view().is_empty());
    }

    #[test]
    fn finished_guadagna_anche_da_stopping() {
        let mut s = AppState::new();
        s.phase = ScanPhase::Stopping;
        s.apply_event(ScanEvent::Finished);
        assert_eq!(s.phase, ScanPhase::Finished);
    }

    #[test]
    fn host_started_ignorato_e_progress_aggiorna_contatori() {
        let mut s = AppState::new();
        s.apply_event(ScanEvent::HostStarted("10.0.0.1".parse().unwrap()));
        assert!(s.rows.is_empty());
        assert_eq!(s.phase, ScanPhase::Idle);
        s.apply_event(ScanEvent::Progress { done: 3, total: 10 });
        assert_eq!((s.done, s.total), (3, 10));
    }

    #[test]
    fn toggle_column_mantiene_ordine_canonico_e_al_meno_una() {
        let mut s = AppState::new();
        // Nasconde una colonna centrale.
        s.toggle_column(Column::Rtt);
        assert_eq!(
            s.visible_columns,
            vec![
                Column::Ip,
                Column::Status,
                Column::Hostname,
                Column::Ports,
                Column::Mac,
                Column::Vendor
            ]
        );
        // La riattiva: rientra nella posizione canonica, non in coda.
        s.toggle_column(Column::Rtt);
        assert_eq!(
            s.visible_columns,
            vec![
                Column::Ip,
                Column::Status,
                Column::Rtt,
                Column::Hostname,
                Column::Ports,
                Column::Mac,
                Column::Vendor
            ]
        );
        // Almeno una colonna resta sempre visibile.
        s.visible_columns = vec![Column::Ip];
        s.toggle_column(Column::Ip);
        assert_eq!(s.visible_columns, vec![Column::Ip]);
    }

    #[test]
    fn toggle_column_nascondere_l_ultima_colonna_e_un_no_op() {
        let mut s = AppState::new();
        s.visible_columns = vec![Column::Ports];
        // Nascondere l'unica colonna visibile non ha effetto.
        s.toggle_column(Column::Ports);
        assert_eq!(s.visible_columns, vec![Column::Ports]);
        // Anche se ripetuto.
        s.toggle_column(Column::Ports);
        assert_eq!(s.visible_columns, vec![Column::Ports]);
    }

    #[test]
    fn toggle_column_riattiva_in_posizione_canonica_anche_da_unica_colonna() {
        let mut s = AppState::new();
        // Nasconde Ip, Stato, RTT, Hostname: restano Ports, Mac, Vendor.
        for col in [Column::Ip, Column::Status, Column::Rtt, Column::Hostname] {
            s.toggle_column(col);
        }
        assert_eq!(
            s.visible_columns,
            vec![Column::Ports, Column::Mac, Column::Vendor]
        );
        // Riattiva Ip: deve essere la prima, non in coda.
        s.toggle_column(Column::Ip);
        assert_eq!(
            s.visible_columns,
            vec![Column::Ip, Column::Ports, Column::Mac, Column::Vendor]
        );
        // Riattiva Stato: tra Ip e Ports.
        s.toggle_column(Column::Status);
        assert_eq!(
            s.visible_columns,
            vec![
                Column::Ip,
                Column::Status,
                Column::Ports,
                Column::Mac,
                Column::Vendor
            ]
        );
    }

    #[test]
    fn toggle_column_ripetuti_non_producono_duplicati() {
        let mut s = AppState::new();
        // Nascondi e riattiva piu volte la stessa colonna.
        for _ in 0..3 {
            s.toggle_column(Column::Hostname);
            s.toggle_column(Column::Hostname);
        }
        assert_eq!(
            s.visible_columns,
            vec![
                Column::Ip,
                Column::Status,
                Column::Rtt,
                Column::Hostname,
                Column::Ports,
                Column::Mac,
                Column::Vendor
            ]
        );
        // Ogni colonna compare una sola volta.
        assert_eq!(s.visible_columns.len(), 7);
    }

    #[test]
    fn column_name_copre_tutte_le_varianti() {
        assert_eq!(Column::Ip.name(), "Ip");
        assert_eq!(Column::Status.name(), "Stato");
        assert_eq!(Column::Rtt.name(), "RTT");
        assert_eq!(Column::Hostname.name(), "Hostname");
        assert_eq!(Column::Ports.name(), "Porte");
        assert_eq!(Column::Mac.name(), "MAC");
        assert_eq!(Column::Vendor.name(), "Vendor");
        assert_eq!(Column::Banner.name(), "Banner");
    }

    #[test]
    fn column_from_name_converte_e_rifiuta_sconosciuti() {
        assert_eq!(Column::from_name("Ip"), Some(Column::Ip));
        assert_eq!(Column::from_name("Stato"), Some(Column::Status));
        assert_eq!(Column::from_name("RTT"), Some(Column::Rtt));
        assert_eq!(Column::from_name("Hostname"), Some(Column::Hostname));
        assert_eq!(Column::from_name("Porte"), Some(Column::Ports));
        assert_eq!(Column::from_name("MAC"), Some(Column::Mac));
        assert_eq!(Column::from_name("Vendor"), Some(Column::Vendor));
        assert_eq!(Column::from_name("Banner"), Some(Column::Banner));
        // Nomi sconosciuti o con casse diverse: nessuno.
        assert_eq!(Column::from_name("Sconosciuta"), None);
        assert_eq!(Column::from_name(""), None);
        assert_eq!(Column::from_name("ip"), None);
        assert_eq!(Column::from_name("mac"), None);
        assert_eq!(Column::from_name("banner"), None);
    }

    #[test]
    fn preferences_default_ha_i_valori_attesi() {
        let p = Preferences::default();
        assert_eq!(p.timeout_ms, 1000);
        assert_eq!(p.threads, 200);
        assert_eq!(p.ports_text, "22,80,443");
        // I campi di rilevamento vengono da ScanConfig::default().
        let d = ScanConfig::default();
        assert_eq!(p.tcp_probe, d.tcp_probe);
        assert_eq!(p.probe_ports_text, ports_to_text(&d.probe_ports));
        assert_eq!(p.retries, d.retries);
        assert_eq!(p.retry_timeout_ms, d.retry_timeout_ms);
        assert_eq!(p.arp_detect, d.arp_detect);
    }

    #[test]
    fn all_columns_ha_le_otto_colonne_in_ordine_canonico() {
        assert_eq!(
            ALL_COLUMNS,
            [
                Column::Ip,
                Column::Status,
                Column::Rtt,
                Column::Hostname,
                Column::Ports,
                Column::Mac,
                Column::Vendor,
                Column::Banner,
            ]
        );
    }

    #[test]
    fn app_state_new_mostra_tutte_le_colonne_tranne_banner() {
        let s = AppState::new();
        assert_eq!(
            s.visible_columns,
            vec![
                Column::Ip,
                Column::Status,
                Column::Rtt,
                Column::Hostname,
                Column::Ports,
                Column::Mac,
                Column::Vendor,
            ]
        );
        assert!(!s.visible_columns.contains(&Column::Banner));
    }

    #[test]
    fn cell_text_colonne_testo_mostra_il_testo_o_un_tratto() {
        let r = host_con_testi(
            "10.0.0.1",
            Some("aa:bb:cc:dd:ee:ff"),
            Some("Apple"),
            Some("80: nginx"),
        );
        assert_eq!(cell_text(&r, Column::Mac), "aa:bb:cc:dd:ee:ff");
        assert_eq!(cell_text(&r, Column::Vendor), "Apple");
        assert_eq!(cell_text(&r, Column::Banner), "80: nginx");
        // Chiave assente: "-".
        let vuoto = host_con_testi("10.0.0.2", None, None, None);
        assert_eq!(cell_text(&vuoto, Column::Mac), "-");
        assert_eq!(cell_text(&vuoto, Column::Vendor), "-");
        assert_eq!(cell_text(&vuoto, Column::Banner), "-");
        // NotAvailable ed Error contano come dato mancante.
        let mut values = BTreeMap::new();
        values.insert("ping".to_string(), FetchValue::Alive { rtt_ms: 1 });
        values.insert("mac".to_string(), FetchValue::NotAvailable);
        values.insert("vendor".to_string(), FetchValue::Error("boom".to_string()));
        let r2 = HostResult {
            ip: "10.0.0.3".parse().unwrap(),
            values,
        };
        assert_eq!(cell_text(&r2, Column::Mac), "-");
        assert_eq!(cell_text(&r2, Column::Vendor), "-");
    }

    /// La colonna Vendor traduce i valori neutri noti (T7.2); le altre
    /// colonne (per esempio MAC) mantengono il valore neutro. La lingua
    /// italiana vale solo dentro `with_language` (T7.2-bis), senza toccare
    /// lo stato globale condiviso.
    #[test]
    fn cell_text_vendor_traduce_solo_la_colonna_vendor() {
        i18n::with_language("it", || {
            let r = host_con_testi(
                "10.0.0.1",
                Some(i18n::VALUE_PRIVATE_MAC),
                Some(i18n::VALUE_PRIVATE_MAC),
                None,
            );
            // Vendor tradotto, MAC invariato (localize solo per Vendor).
            assert_eq!(cell_text(&r, Column::Vendor), "(MAC privato/casuale)");
            assert_eq!(cell_text(&r, Column::Mac), "(private/random MAC)");
        });
    }

    #[test]
    fn ordinamento_vendor_case_insensitive_con_mancanti_in_fondo() {
        let mut s = state_with(vec![
            host_con_testi("10.0.0.1", None, Some("zeta"), None),
            host_con_testi("10.0.0.2", None, None, None),
            host_con_testi("10.0.0.3", None, Some("Alpha"), None),
            host_con_testi("10.0.0.4", None, Some("beta"), None),
        ]);
        s.toggle_sort(Column::Vendor);
        // Asc: alfabetico ignorando le maiuscole (Alpha, beta, zeta);
        // il dato mancante resta in fondo.
        assert_eq!(s.view().to_vec(), vec![2, 3, 0, 1]);
        s.toggle_sort(Column::Vendor);
        // Desc: alfabetico inverso; il dato mancante resta comunque in fondo.
        assert_eq!(s.view().to_vec(), vec![0, 3, 2, 1]);
    }

    #[test]
    fn ordinamento_mac_e_banner_ignorano_le_maiuscole() {
        let mut s = state_with(vec![
            host_con_testi("10.0.0.1", Some("FF:FF:FF:FF:FF:FF"), None, Some("zzz")),
            host_con_testi("10.0.0.2", Some("aa:bb:cc:dd:ee:ff"), None, Some("aaa")),
        ]);
        s.toggle_sort(Column::Mac);
        // "aa:..." prima di "FF:..." ignorando le casse.
        assert_eq!(s.view().to_vec(), vec![1, 0]);
        s.toggle_sort(Column::Banner);
        // "aaa" prima di "zzz" ignorando le casse.
        assert_eq!(s.view().to_vec(), vec![1, 0]);
    }

    #[test]
    fn error_count_con_zero_uno_e_tre_host() {
        // Nessun host: nessun errore.
        assert_eq!(error_count(&[]), 0);
        // Un host con ping in errore: un errore.
        let uno = vec![error_host("10.0.0.1")];
        assert_eq!(error_count(&uno), 1);
        // Tre host: uno vivo, uno con ping in errore, uno morto ma con un
        // altro valore in errore (basta un solo valore in errore per contare).
        let mut values = BTreeMap::new();
        values.insert("ping".to_string(), FetchValue::Dead);
        values.insert("vendor".to_string(), FetchValue::Error("boom".to_string()));
        let morto_con_errore = HostResult {
            ip: "10.0.0.3".parse().unwrap(),
            values,
        };
        let tre = vec![
            host("10.0.0.1", Some(1), None, vec![]),
            error_host("10.0.0.2"),
            morto_con_errore,
        ];
        assert_eq!(error_count(&tre), 2);
    }

    /// Gli stati della cella in italiano (T7.6).
    #[test]
    fn cell_text_status_errore_con_ping_error() {
        i18n::with_language("it", || {
            let r = error_host("10.0.0.1");
            assert_eq!(cell_text(&r, Column::Status), "errore");
            // Vivo e morto restano invariati.
            let vivo = host("10.0.0.2", Some(1), None, vec![]);
            assert_eq!(cell_text(&vivo, Column::Status), "vivo");
            let morto = host("10.0.0.3", None, None, vec![]);
            assert_eq!(cell_text(&morto, Column::Status), "morto");
        });
    }

    /// Gli stati della cella in inglese (T7.6): "alive", "dead", "error".
    #[test]
    fn cell_text_status_in_inglese() {
        i18n::with_language("en", || {
            let vivo = host("10.0.0.1", Some(1), None, vec![]);
            assert_eq!(cell_text(&vivo, Column::Status), "alive");
            let morto = host("10.0.0.2", None, None, vec![]);
            assert_eq!(cell_text(&morto, Column::Status), "dead");
            let err = error_host("10.0.0.3");
            assert_eq!(cell_text(&err, Column::Status), "error");
        });
    }

    /// `status_kind` classifies an alive host (T9.4b-B).
    #[test]
    fn status_kind_alive() {
        let r = host("10.0.0.1", Some(1), None, vec![]);
        assert_eq!(status_kind(&r), StatusKind::Alive);
    }

    /// `status_kind` classifies a dead host without ping error (T9.4b-B).
    #[test]
    fn status_kind_dead() {
        let r = host("10.0.0.2", None, None, vec![]);
        assert_eq!(status_kind(&r), StatusKind::Dead);
    }

    /// `status_kind` reports Error when the ping probe failed (T9.4b-B).
    #[test]
    fn status_kind_error_when_ping_failed() {
        let r = error_host("10.0.0.3");
        assert_eq!(status_kind(&r), StatusKind::Error);
    }

    #[test]
    fn error_summary_message_assente_senza_errori() {
        let results = vec![host("10.0.0.1", Some(1), None, vec![])];
        assert!(error_summary_message(&results).is_none());
    }

    /// Il riepilogo degli host non verificati in italiano (T7.5): il testo
    /// e tradotto, la lingua italiana e fissata per il solo thread di test
    /// (`with_language`, senza toccare lo stato globale).
    #[test]
    fn error_summary_message_presente_con_errori() {
        i18n::with_language("it", || {
            let results = vec![error_host("10.0.0.1")];
            let msg = error_summary_message(&results).expect("messaggio atteso");
            assert!(msg.contains("1 host non verificati"), "msg: {msg}");
            assert!(
                msg.contains("abbassa i thread nelle Preferenze"),
                "msg: {msg}"
            );
        });
    }

    /// Lo stesso riepilogo in inglese (T7.5): testo diverso, segnaposto
    /// `{count}` sostituito.
    #[test]
    fn error_summary_message_in_inglese() {
        i18n::with_language("en", || {
            let results = vec![error_host("10.0.0.1")];
            let msg = error_summary_message(&results).expect("messaggio atteso");
            assert_eq!(
                msg,
                "1 hosts unverified due to resource errors (too many open files?): lower the threads in Preferences."
            );
        });
    }

    /// All'arrivo di Finished il riepilogo degli host non verificati viene
    /// impostato (testo italiano, T7.5: dentro `with_language`).
    #[test]
    fn finished_imposta_riepilogo_errori_se_status_vuoto() {
        i18n::with_language("it", || {
            let mut s = AppState::new();
            s.apply_event(ScanEvent::HostDone(error_host("10.0.0.1")));
            s.apply_event(ScanEvent::Finished);
            assert!(
                s.status_message.contains("non verificati"),
                "status: {}",
                s.status_message
            );
        });
    }

    /// Con l'avviso di concorrenza ridotta gia presente e errori > 0,
    /// entrambi i testi devono comparire su una sola riga (italiano, T7.5).
    #[test]
    fn finished_unisce_riepilogo_con_avviso_esistente() {
        i18n::with_language("it", || {
            let mut s = AppState::new();
            s.status_message =
                "Concorrenza ridotta da 200 a 27 per il limite di file aperti.".to_string();
            s.apply_event(ScanEvent::HostDone(error_host("10.0.0.1")));
            s.apply_event(ScanEvent::Finished);
            assert_eq!(
                s.status_message,
                "Concorrenza ridotta da 200 a 27 per il limite di file aperti. | 1 host non verificati per errori di risorse (troppi file aperti?): abbassa i thread nelle Preferenze."
            );
        });
    }

    #[test]
    fn finished_senza_errori_non_imposta_riepilogo() {
        let mut s = AppState::new();
        s.apply_event(ScanEvent::HostDone(host("10.0.0.1", Some(1), None, vec![])));
        s.apply_event(ScanEvent::Finished);
        assert!(s.status_message.is_empty());
    }

    #[test]
    fn finished_senza_errori_lascia_invariato_avviso_esistente() {
        // error_count == 0: lo status_message esistente non viene toccato.
        let mut s = AppState::new();
        s.status_message =
            "Concorrenza ridotta da 200 a 27 per il limite di file aperti.".to_string();
        s.apply_event(ScanEvent::HostDone(host("10.0.0.1", Some(1), None, vec![])));
        s.apply_event(ScanEvent::Finished);
        assert_eq!(
            s.status_message,
            "Concorrenza ridotta da 200 a 27 per il limite di file aperti."
        );
    }

    #[test]
    fn merge_status_copre_tutti_i_casi() {
        // existing vuoto -> solo summary.
        assert_eq!(merge_status("", "riepilogo"), "riepilogo");
        // summary vuoto -> solo existing.
        assert_eq!(merge_status("avviso", ""), "avviso");
        // entrambi vuoti -> stringa vuota.
        assert_eq!(merge_status("", ""), "");
        // entrambi presenti -> una sola riga separata da " | ".
        assert_eq!(merge_status("avviso", "riepilogo"), "avviso | riepilogo");
    }

    #[test]
    fn concurrency_warning_gui_nessuno_se_effective_non_minore() {
        assert!(concurrency_warning(200, 200).is_none());
    }

    /// L'avviso di concorrenza ridotta in italiano (T7.5): il testo e
    /// tradotto, la lingua italiana e fissata per il solo thread di test.
    #[test]
    fn concurrency_warning_gui_messaggio_se_effective_minore() {
        i18n::with_language("it", || {
            let msg = concurrency_warning(200, 27).expect("avviso atteso");
            assert_eq!(
                msg,
                "Concorrenza ridotta da 200 a 27 per il limite di file aperti."
            );
        });
    }

    /// Lo stesso avviso in inglese (T7.5): segnaposto `{threads}` e
    /// `{effective}` sostituiti.
    #[test]
    fn concurrency_warning_gui_in_inglese() {
        i18n::with_language("en", || {
            let msg = concurrency_warning(200, 27).expect("avviso atteso");
            assert_eq!(
                msg,
                "Concurrency reduced from 200 to 27 due to the open file limit."
            );
        });
    }

    /// `label()` cambia con la lingua mentre `name()` resta l'identificatore
    /// stabile del file di configurazione (T7.5).
    #[test]
    fn label_cambia_con_la_lingua_name_no() {
        for col in ALL_COLUMNS {
            let name_it = i18n::with_language("it", || col.name().to_string());
            let name_en = i18n::with_language("en", || col.name().to_string());
            assert_eq!(name_it, name_en, "name() non deve cambiare: {col:?}");
            let label_it = i18n::with_language("it", || col.label());
            let label_en = i18n::with_language("en", || col.label());
            assert!(!label_it.is_empty() && !label_en.is_empty());
        }
        // Le etichette che davvero differiscono tra le due lingue.
        i18n::with_language("it", || {
            assert_eq!(Column::Ip.label(), "IP");
            assert_eq!(Column::Status.label(), "Stato");
            assert_eq!(Column::Ports.label(), "Porte");
        });
        i18n::with_language("en", || {
            assert_eq!(Column::Ip.label(), "IP");
            assert_eq!(Column::Status.label(), "Status");
            assert_eq!(Column::Ports.label(), "Ports");
        });
    }

    /// `set_status` stores both the message and its severity (T9.3b).
    #[test]
    fn set_status_sets_message_and_severity() {
        let mut s = AppState::new();
        // Default severity is Info.
        assert_eq!(s.status_severity, StatusSeverity::Info);
        s.set_status(StatusSeverity::Warning, "careful".to_string());
        assert_eq!(s.status_message, "careful");
        assert_eq!(s.status_severity, StatusSeverity::Warning);
        s.set_status(StatusSeverity::Error, "boom".to_string());
        assert_eq!(s.status_message, "boom");
        assert_eq!(s.status_severity, StatusSeverity::Error);
    }

    /// `begin_scan` clears the message and resets the severity to Info
    /// (T9.3b).
    #[test]
    fn begin_scan_resets_status_message_and_severity() {
        let mut s = AppState::new();
        s.set_status(StatusSeverity::Error, "boom".to_string());
        s.begin_scan();
        assert!(s.status_message.is_empty());
        assert_eq!(s.status_severity, StatusSeverity::Info);
    }

    /// Severity ordering (Info < Warning < Error), default Info, and
    /// `max` keeps the higher one (T9.3b).
    #[test]
    fn status_severity_ordering_and_max() {
        assert!(StatusSeverity::Info < StatusSeverity::Warning);
        assert!(StatusSeverity::Warning < StatusSeverity::Error);
        assert_eq!(StatusSeverity::default(), StatusSeverity::Info);
        assert_eq!(
            StatusSeverity::Info.max(StatusSeverity::Warning),
            StatusSeverity::Warning
        );
        assert_eq!(
            StatusSeverity::Error.max(StatusSeverity::Warning),
            StatusSeverity::Error
        );
        assert_eq!(
            StatusSeverity::Info.max(StatusSeverity::Info),
            StatusSeverity::Info
        );
    }

    /// Finished with resource errors: the severity is at least Warning
    /// and the summary is merged into the existing message as before
    /// (T9.3b). Italian text, language fixed for this test only.
    #[test]
    fn finished_with_resource_errors_raises_severity_and_merges_text() {
        i18n::with_language("it", || {
            let mut s = AppState::new();
            s.set_status(
                StatusSeverity::Warning,
                "Concorrenza ridotta da 200 a 27 per il limite di file aperti.".to_string(),
            );
            s.apply_event(ScanEvent::HostDone(error_host("10.0.0.1")));
            s.apply_event(ScanEvent::Finished);
            assert!(s.status_severity >= StatusSeverity::Warning);
            assert_eq!(
                s.status_message,
                "Concorrenza ridotta da 200 a 27 per il limite di file aperti. | 1 host non verificati per errori di risorse (troppi file aperti?): abbassa i thread nelle Preferenze."
            );
        });
    }

    /// Finished with resource errors on top of an existing Error message:
    /// the severity stays Error (max(Error, Warning) = Error) and the
    /// summary is still merged (T9.3b).
    #[test]
    fn finished_with_resource_errors_keeps_error_severity() {
        i18n::with_language("it", || {
            let mut s = AppState::new();
            s.set_status(StatusSeverity::Error, "errore".to_string());
            s.apply_event(ScanEvent::HostDone(error_host("10.0.0.1")));
            s.apply_event(ScanEvent::Finished);
            assert_eq!(s.status_severity, StatusSeverity::Error);
            assert!(s.status_message.contains("non verificati"));
        });
    }

    /// Finished without errors: the severity and the message are left
    /// unchanged (T9.3b).
    #[test]
    fn finished_without_errors_keeps_status_and_severity_unchanged() {
        let mut s = AppState::new();
        s.set_status(StatusSeverity::Warning, "attenzione".to_string());
        s.apply_event(ScanEvent::HostDone(host("10.0.0.1", Some(1), None, vec![])));
        s.apply_event(ScanEvent::Finished);
        assert_eq!(s.status_message, "attenzione");
        assert_eq!(s.status_severity, StatusSeverity::Warning);
    }

    /// T9.7-C1: a fresh state has no saved column widths.
    #[test]
    fn column_width_empty_map_returns_none() {
        let s = AppState::new();
        assert_eq!(s.column_width(Column::Ip), None);
        assert!(s.column_widths().is_empty());
    }

    /// T9.7-C1: set then get returns the saved width.
    #[test]
    fn set_then_get_column_width_returns_some() {
        let mut s = AppState::new();
        s.set_column_width(Column::Rtt, 95.5);
        assert_eq!(s.column_width(Column::Rtt), Some(95.5));
    }

    /// T9.7-C1: NaN, infinite, zero and negative widths are not saved.
    #[test]
    fn set_column_width_ignores_invalid_values() {
        let mut s = AppState::new();
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -3.0] {
            s.set_column_width(Column::Ip, bad);
            assert_eq!(s.column_width(Column::Ip), None, "valore: {bad}");
        }
        assert!(s.column_widths().is_empty());
    }

    /// T9.7-C1: clear removes the saved width; clearing an absent
    /// column is a no-op.
    #[test]
    fn clear_column_width_removes_the_saved_width() {
        let mut s = AppState::new();
        s.set_column_width(Column::Hostname, 220.0);
        s.clear_column_width(Column::Hostname);
        assert_eq!(s.column_width(Column::Hostname), None);
        s.clear_column_width(Column::Hostname);
        assert!(s.column_widths().is_empty());
    }

    /// T9.7-C1: set_column_widths replaces the whole map (used when the
    /// settings file is loaded).
    #[test]
    fn set_column_widths_replaces_the_whole_map() {
        let mut s = AppState::new();
        s.set_column_width(Column::Ip, 130.0);
        let mut widths = BTreeMap::new();
        widths.insert("RTT".to_string(), 60.0);
        s.set_column_widths(widths);
        assert_eq!(s.column_width(Column::Ip), None);
        assert_eq!(s.column_width(Column::Rtt), Some(60.0));
        assert_eq!(s.column_widths().len(), 1);
    }

    /// T9.7-C1: different columns use different keys (`Column::name()`).
    #[test]
    fn different_columns_use_different_keys() {
        let mut s = AppState::new();
        s.set_column_width(Column::Ip, 130.0);
        s.set_column_width(Column::Status, 96.0);
        assert_eq!(s.column_width(Column::Ip), Some(130.0));
        assert_eq!(s.column_width(Column::Status), Some(96.0));
        assert_eq!(s.column_widths().len(), 2);
        assert!(s.column_widths().contains_key(Column::Ip.name()));
        assert!(s.column_widths().contains_key(Column::Status.name()));
    }

    /// T9.9-B1: unique temp path for the ARP file validation tests
    /// (pid plus a counter, like the other tests in this crate).
    fn unique_arp_test_path(tag: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "netward_state_arp_{tag}_{}_{}",
            std::process::id(),
            n
        ))
    }

    /// T9.9-B1: an empty or spaces-only ARP file text is valid (system
    /// table, no file check).
    #[test]
    fn validate_arp_file_empty_or_spaces_only_is_ok() {
        let p = Preferences {
            arp_file_text: String::new(),
            ..Preferences::default()
        };
        assert!(p.validate_arp_file().is_ok());
        let p = Preferences {
            arp_file_text: "   ".to_string(),
            ..Preferences::default()
        };
        assert!(p.validate_arp_file().is_ok());
    }

    /// T9.9-B1: an existing regular file is valid, even with surrounding
    /// spaces in the text (the file content is never read).
    #[test]
    fn validate_arp_file_existing_file_is_ok() {
        let path = unique_arp_test_path("ok");
        std::fs::write(&path, b"? (192.0.2.1) at 0:0:0:0:0:1 on en0").expect("test file written");
        let p = Preferences {
            arp_file_text: path.to_string_lossy().into_owned(),
            ..Preferences::default()
        };
        assert!(p.validate_arp_file().is_ok());
        // Surrounding spaces are trimmed before the check.
        let p = Preferences {
            arp_file_text: format!("  {}  ", path.to_string_lossy()),
            ..Preferences::default()
        };
        assert!(p.validate_arp_file().is_ok());
        let _ = std::fs::remove_file(&path);
    }

    /// T9.9-B1: a missing file is an error whose message contains the
    /// trimmed path (the "-" stdin marker is not special in the GUI: it
    /// simply does not exist, like any other path).
    #[test]
    fn validate_arp_file_missing_file_is_err_with_path() {
        let path = unique_arp_test_path("missing");
        let p = Preferences {
            arp_file_text: format!("  {}  ", path.to_string_lossy()),
            ..Preferences::default()
        };
        let err = p.validate_arp_file().expect_err("atteso errore");
        assert!(
            err.contains(&path.to_string_lossy().to_string()),
            "msg: {err}"
        );
        let p = Preferences {
            arp_file_text: "-".to_string(),
            ..Preferences::default()
        };
        let err = p.validate_arp_file().expect_err("atteso errore");
        assert!(err.contains("-"), "msg: {err}");
    }

    /// T9.9-B1: an existing directory is not a regular file: error.
    #[test]
    fn validate_arp_file_directory_is_err() {
        let dir = unique_arp_test_path("dir");
        std::fs::create_dir_all(&dir).expect("test dir created");
        let p = Preferences {
            arp_file_text: dir.to_string_lossy().into_owned(),
            ..Preferences::default()
        };
        let err = p.validate_arp_file().expect_err("atteso errore");
        assert!(
            err.contains(&dir.to_string_lossy().to_string()),
            "msg: {err}"
        );
        let _ = std::fs::remove_dir(&dir);
    }

    /// T9.9-C1: no rows -> no hint.
    #[test]
    fn arp_hint_needed_false_when_no_rows() {
        assert!(!arp_hint_needed(&[], false, true));
    }

    /// T9.9-C1: only dead hosts -> no hint.
    #[test]
    fn arp_hint_needed_false_when_only_dead_hosts() {
        let rows = vec![
            host("10.0.0.1", None, None, vec![]),
            host("10.0.0.2", None, None, vec![]),
        ];
        assert!(!arp_hint_needed(&rows, false, true));
    }

    /// T9.9-C1: an alive host without MAC on macOS with no ARP file ->
    /// hint needed.
    #[test]
    fn arp_hint_needed_true_for_alive_host_without_mac_on_macos() {
        let rows = vec![host_con_testi("10.0.0.1", None, None, None)];
        assert!(arp_hint_needed(&rows, false, true));
    }

    /// T9.9-C1: same case but not macOS -> no hint.
    #[test]
    fn arp_hint_needed_false_when_not_macos() {
        let rows = vec![host_con_testi("10.0.0.1", None, None, None)];
        assert!(!arp_hint_needed(&rows, false, false));
    }

    /// T9.9-C1: same case but an ARP file is set -> no hint.
    #[test]
    fn arp_hint_needed_false_when_arp_file_set() {
        let rows = vec![host_con_testi("10.0.0.1", None, None, None)];
        assert!(!arp_hint_needed(&rows, true, true));
    }

    /// T9.9-C1: one alive host with a MAC is enough -> no hint, even
    /// with another alive host without one.
    #[test]
    fn arp_hint_needed_false_when_any_alive_host_has_mac() {
        let rows = vec![
            host_con_testi("10.0.0.1", Some("aa:bb:cc:dd:ee:01"), None, None),
            host_con_testi("10.0.0.2", None, None, None),
        ];
        assert!(!arp_hint_needed(&rows, false, true));
    }

    /// T9.9-C1: an empty "mac" text does not count as a MAC found.
    #[test]
    fn arp_hint_needed_true_when_mac_text_is_empty() {
        let rows = vec![host_con_testi("10.0.0.1", Some(""), None, None)];
        assert!(arp_hint_needed(&rows, false, true));
    }

    /// T9.9-C1: when the hint is needed, the status message contains the
    /// translated `gui_status_arp_hint` text and the severity is at
    /// least Warning.
    #[test]
    fn apply_arp_hint_sets_message_and_severity_when_needed() {
        i18n::with_language("en", || {
            let hint = i18n::tr("gui_status_arp_hint");
            let mut s = state_with(vec![host_con_testi("10.0.0.1", None, None, None)]);
            s.apply_arp_hint(false, true);
            assert!(
                s.status_message.contains(&hint),
                "status: {}",
                s.status_message
            );
            assert!(s.status_severity >= StatusSeverity::Warning);
        });
    }

    /// T9.9-C1: an existing message is merged with the hint using " | ".
    #[test]
    fn apply_arp_hint_merges_with_existing_message() {
        i18n::with_language("en", || {
            let hint = i18n::tr("gui_status_arp_hint");
            let mut s = state_with(vec![host_con_testi("10.0.0.1", None, None, None)]);
            s.set_status(StatusSeverity::Info, "existing".to_string());
            s.apply_arp_hint(false, true);
            assert_eq!(s.status_message, format!("existing | {hint}"));
            assert!(s.status_severity >= StatusSeverity::Warning);
        });
    }

    /// T9.9-C1: when the hint is not needed, message and severity are
    /// left unchanged.
    #[test]
    fn apply_arp_hint_noop_when_not_needed() {
        let mut s = state_with(vec![host_con_testi(
            "10.0.0.1",
            Some("aa:bb:cc:dd:ee:01"),
            None,
            None,
        )]);
        s.set_status(StatusSeverity::Info, "attenzione".to_string());
        s.apply_arp_hint(false, true);
        assert_eq!(s.status_message, "attenzione");
        assert_eq!(s.status_severity, StatusSeverity::Info);
    }

    /// T9.9-C1: `apply_arp_hint` does not change `phase` or `rows`.
    #[test]
    fn apply_arp_hint_does_not_change_phase_or_rows() {
        let mut s = state_with(vec![host_con_testi("10.0.0.1", None, None, None)]);
        let phase_before = s.phase;
        let rows_before = s.rows.len();
        s.apply_arp_hint(false, true);
        assert_eq!(s.phase, phase_before);
        assert_eq!(s.rows.len(), rows_before);
    }

    /// T9.9-E: "~" alone becomes the home directory; "~/arp.txt" is
    /// joined with the home directory.
    #[test]
    fn expand_home_expands_tilde_with_explicit_home() {
        assert_eq!(expand_home("~", Some("/Users/x")), "/Users/x");
        assert_eq!(
            expand_home("~/arp.txt", Some("/Users/x")),
            "/Users/x/arp.txt"
        );
    }

    /// T9.9-E: a home directory with a trailing separator does not
    /// produce a doubled separator.
    #[test]
    fn expand_home_does_not_double_trailing_separator() {
        assert_eq!(
            expand_home("~/arp.txt", Some("/Users/x/")),
            "/Users/x/arp.txt"
        );
        assert_eq!(
            expand_home("~\\arp.txt", Some("C:\\Users\\x\\")),
            "C:\\Users\\x\\arp.txt"
        );
    }

    /// T9.9-E: paths without a leading "~" are left unchanged.
    #[test]
    fn expand_home_leaves_plain_paths_unchanged() {
        assert_eq!(expand_home("/tmp/a.txt", Some("/Users/x")), "/tmp/a.txt");
    }

    /// T9.9-E: "~user/..." is not expanded (only "~" and "~/" count).
    #[test]
    fn expand_home_leaves_tilde_user_unchanged() {
        assert_eq!(expand_home("~bob/a", Some("/Users/x")), "~bob/a");
    }

    /// T9.9-E: with home None or empty the path is left unchanged.
    #[test]
    fn expand_home_without_home_is_unchanged() {
        assert_eq!(expand_home("~/arp.txt", None), "~/arp.txt");
        assert_eq!(expand_home("~/arp.txt", Some("")), "~/arp.txt");
        assert_eq!(expand_home("~", None), "~");
        assert_eq!(expand_home("~", Some("")), "~");
    }

    /// T9.9-E: `to_config` expands "~/arp.txt" when HOME is set in the
    /// test process; the result must not start with "~". When HOME is
    /// not set the test is skipped (it would depend on the
    /// environment); `expand_home` is tested directly above.
    #[test]
    fn to_config_expands_tilde_arp_file_when_home_is_set() {
        let Ok(home) = std::env::var("HOME") else {
            return; // environment-dependent: skip, expand_home is tested directly
        };
        if home.is_empty() {
            return;
        }
        let p = Preferences {
            arp_file_text: "~/arp.txt".to_string(),
            ..Preferences::default()
        };
        let cfg = p.to_config().expect("valido");
        let path = cfg.arp_file.expect("arp file set");
        let text = path.to_string_lossy().into_owned();
        assert!(!text.starts_with('~'), "path: {text}");
        assert_eq!(
            text,
            format!("{}/arp.txt", home.trim_end_matches(['/', '\\']))
        );
    }
}
