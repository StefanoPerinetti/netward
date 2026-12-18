use rustscan_core::{
    config::ScanConfig,
    result::{FetchValue, HostResult, ScanEvent},
};
use std::cmp::Ordering;
use std::collections::HashSet;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanPhase {
    Idle,
    Running,
    Stopping,
    Finished,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    Ip,
    Status,
    Rtt,
    Hostname,
    Ports,
}

impl Column {
    /// Nome mostrato nell'intestazione della tabella e usato come chiave
    /// nel file di configurazione.
    pub fn name(&self) -> &'static str {
        match self {
            Column::Ip => "Ip",
            Column::Status => "Stato",
            Column::Rtt => "RTT",
            Column::Hostname => "Hostname",
            Column::Ports => "Porte",
        }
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
            _ => None,
        }
    }
}

/// Tutte le colonne in ordine canonico (Ip, Stato, RTT, Hostname, Porte).
/// Usato dal menu "Colonne" della GUI e per reinserire una colonna nella
/// posizione corretta quando la si mostra di nuovo.
pub const ALL_COLUMNS: [Column; 5] = [
    Column::Ip,
    Column::Status,
    Column::Rtt,
    Column::Hostname,
    Column::Ports,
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
}

impl Preferences {
    /// Converte in ScanConfig; errore leggibile se le porte non sono valide.
    pub fn to_config(&self) -> Result<ScanConfig, String> {
        if self.timeout_ms == 0 {
            return Err("Il timeout deve essere maggiore di zero millisecondi.".to_string());
        }
        if self.threads == 0 || self.threads > 5000 {
            return Err(format!(
                "Il numero di thread deve essere tra 1 e 5000 (valore attuale: {}).",
                self.threads
            ));
        }
        let ports = parse_ports(&self.ports_text)?;
        if ports.is_empty() {
            return Err("L'elenco delle porte non puo essere vuoto.".to_string());
        }
        Ok(ScanConfig {
            max_concurrency: self.threads,
            timeout_ms: self.timeout_ms,
            ports,
            ..ScanConfig::default()
        })
    }
}

impl Default for Preferences {
    /// Valori predefiniti delle preferenze: timeout 1000 ms, 200 thread,
    /// porte 22/80/443.
    fn default() -> Self {
        Self {
            timeout_ms: 1000,
            threads: 200,
            ports_text: "22,80,443".to_string(),
        }
    }
}

/// Converte una stringa in numero di porta valido (1-65535).
fn parse_port_num(s: &str) -> Result<u16, String> {
    let n: u32 = s
        .parse()
        .map_err(|_| format!("\"{s}\" non e un numero di porta valido."))?;
    if n == 0 || n > 65535 {
        return Err(format!(
            "Porta {n} fuori intervallo: deve essere tra 1 e 65535."
        ));
    }
    Ok(n as u16)
}

/// Parser locale delle porte: voci separate da virgola, ciascuna singola
/// (es. "80") o intervallo (es. "8000-8010"); porte 1-65535, senza duplicati.
fn parse_ports(text: &str) -> Result<Vec<u16>, String> {
    let mut ports: Vec<u16> = Vec::new();
    let mut seen = HashSet::new();
    for item in text.split(',') {
        let item = item.trim();
        if item.is_empty() {
            return Err("Voce porte vuota: usa un elenco tipo \"22,80,8000-8010\".".to_string());
        }
        let (start, end) = match item.split_once('-') {
            Some((s, e)) => {
                let s = parse_port_num(s.trim())?;
                let e = parse_port_num(e.trim())?;
                if s > e {
                    return Err(format!(
                        "Intervallo non valido: \"{item}\" (inizio maggiore della fine)."
                    ));
                }
                (s, e)
            }
            None => {
                let p = parse_port_num(item)?;
                (p, p)
            }
        };
        for p in start..=end {
            if !seen.insert(p) {
                return Err(format!("Porta {p} duplicata nell'elenco."));
            }
            ports.push(p);
        }
    }
    Ok(ports)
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
    view: Vec<usize>,
    dirty: bool,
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
            visible_columns: vec![
                Column::Ip,
                Column::Status,
                Column::Rtt,
                Column::Hostname,
                Column::Ports,
            ],
            status_message: String::new(),
            view: Vec::new(),
            dirty: false,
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
            // Da Stopping si passa comunque a Finished.
            ScanEvent::Finished => self.phase = ScanPhase::Finished,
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
    /// l'ordine canonico (Ip, Stato, RTT, Hostname, Porte). Almeno una
    /// colonna resta sempre visibile: nascondere l'ultima e un no-op.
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
}

/// Estrae il valore RTT (in ms) se il fetcher "ping" ha riportato Alive.
fn rtt_of(r: &HostResult) -> Option<u32> {
    match r.values.get("ping") {
        Some(FetchValue::Alive { rtt_ms }) => Some(*rtt_ms),
        _ => None,
    }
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

/// Confronta due righe secondo colonna e direzione.
/// Nota: per Rtt i morti restano in fondo in entrambe le direzioni;
/// per Status in Asc i vivi vengono prima.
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
    }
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

/// Testo della cella per una colonna ("-" se il dato manca).
pub fn cell_text(r: &HostResult, col: Column) -> String {
    match col {
        Column::Ip => r.ip.to_string(),
        Column::Status => {
            if r.is_alive() {
                "vivo".to_string()
            } else {
                "morto".to_string()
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

    /// Stato con le righe gia caricate tramite HostDone.
    fn state_with(rows: Vec<HostResult>) -> AppState {
        let mut s = AppState::new();
        for r in rows {
            s.apply_event(ScanEvent::HostDone(r));
        }
        s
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

    #[test]
    fn to_config_valido() {
        let p = Preferences {
            timeout_ms: 500,
            threads: 50,
            ports_text: "22, 80, 8000-8002".into(),
        };
        let cfg = p.to_config().unwrap();
        assert_eq!(cfg.timeout_ms, 500);
        assert_eq!(cfg.max_concurrency, 50);
        assert_eq!(cfg.ports, vec![22, 80, 8000, 8001, 8002]);
        assert!(cfg.skip_dead_hosts);
    }

    #[test]
    fn to_config_non_valido() {
        let base = Preferences {
            timeout_ms: 500,
            threads: 50,
            ports_text: "22".into(),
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
        for bad in [
            "0",
            "65536",
            "22,22",
            "abc",
            "80-22",
            "",
            "22,",
            "8000-8010,8001",
        ] {
            let mut p = base.clone();
            p.ports_text = bad.into();
            assert!(p.to_config().is_err(), "atteso errore per {bad:?}");
        }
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

    #[test]
    fn cell_text_formatta_i_campi() {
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
            vec![Column::Ip, Column::Status, Column::Hostname, Column::Ports]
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
                Column::Ports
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
        // Nasconde Ip, Stato, RTT, Hostname: resta solo Ports.
        for col in [Column::Ip, Column::Status, Column::Rtt, Column::Hostname] {
            s.toggle_column(col);
        }
        assert_eq!(s.visible_columns, vec![Column::Ports]);
        // Riattiva Ip: deve essere la prima, non in coda.
        s.toggle_column(Column::Ip);
        assert_eq!(s.visible_columns, vec![Column::Ip, Column::Ports]);
        // Riattiva Stato: tra Ip e Ports.
        s.toggle_column(Column::Status);
        assert_eq!(
            s.visible_columns,
            vec![Column::Ip, Column::Status, Column::Ports]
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
                Column::Ports
            ]
        );
        // Ogni colonna compare una sola volta.
        assert_eq!(s.visible_columns.len(), 5);
    }

    #[test]
    fn column_name_copre_tutte_le_varianti() {
        assert_eq!(Column::Ip.name(), "Ip");
        assert_eq!(Column::Status.name(), "Stato");
        assert_eq!(Column::Rtt.name(), "RTT");
        assert_eq!(Column::Hostname.name(), "Hostname");
        assert_eq!(Column::Ports.name(), "Porte");
    }

    #[test]
    fn column_from_name_converte_e_rifiuta_sconosciuti() {
        assert_eq!(Column::from_name("Ip"), Some(Column::Ip));
        assert_eq!(Column::from_name("Stato"), Some(Column::Status));
        assert_eq!(Column::from_name("RTT"), Some(Column::Rtt));
        assert_eq!(Column::from_name("Hostname"), Some(Column::Hostname));
        assert_eq!(Column::from_name("Porte"), Some(Column::Ports));
        // Nomi sconosciuti o con casse diverse: nessuno.
        assert_eq!(Column::from_name("Banner"), None);
        assert_eq!(Column::from_name(""), None);
        assert_eq!(Column::from_name("ip"), None);
    }

    #[test]
    fn preferences_default_ha_i_valori_attesi() {
        let p = Preferences::default();
        assert_eq!(p.timeout_ms, 1000);
        assert_eq!(p.threads, 200);
        assert_eq!(p.ports_text, "22,80,443");
    }
}
