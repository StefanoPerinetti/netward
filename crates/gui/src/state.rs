#![allow(unused)]

use rustscan_core::{
    config::ScanConfig,
    result::{HostResult, ScanEvent},
};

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
        todo!()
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
    view: Vec<usize>,
    dirty: bool,
}

impl AppState {
    pub fn new() -> Self {
        todo!()
    }
    /// Svuota risultati e contatori e passa a Running.
    pub fn begin_scan(&mut self) {
        todo!()
    }
    /// Aggiorna lo stato con un evento dello scanner.
    pub fn apply_event(&mut self, ev: ScanEvent) {
        todo!()
    }
    /// Indici delle righe visibili (filtrate e ordinate); ricalcola solo se dirty.
    pub fn view(&mut self) -> &[usize] {
        todo!()
    }
    /// Clic sull'intestazione: None -> Asc -> Desc -> Asc ...
    pub fn toggle_sort(&mut self, col: Column) {
        todo!()
    }
    pub fn set_only_alive(&mut self, v: bool) {
        todo!()
    }
    pub fn set_text_filter(&mut self, s: String) {
        todo!()
    }
}

/// Compone la stringa di target dai due campi: "a" + "b" -> "a-b"; solo "a" -> "a"
/// (cosi accetta anche CIDR e liste scritti nel primo campo).
pub fn build_target_string(start: &str, end: &str) -> String {
    todo!()
}

/// Testo della cella per una colonna ("-" se il dato manca).
pub fn cell_text(r: &HostResult, col: Column) -> String {
    todo!()
}
