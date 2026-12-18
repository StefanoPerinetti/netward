use eframe::egui;
use rustscan_core::{config::ScanConfig, result::ScanEvent};
use std::net::IpAddr;

/// Ponte tra il runtime tokio e la UI. Implementato in T3.2.
pub struct Worker {}

impl Worker {
    /// Crea il runtime tokio multi-thread.
    pub fn new() -> Result<Self, std::io::Error> {
        todo!()
    }

    /// Avvia una scansione (cancella quella precedente, se attiva).
    pub fn start(&mut self, targets: Vec<IpAddr>, config: ScanConfig, ctx: egui::Context) {
        todo!()
    }

    /// Richiede l'interruzione della scansione in corso.
    pub fn stop(&self) {
        todo!()
    }

    /// Restituisce al massimo `max` eventi, senza bloccare.
    pub fn poll(&mut self, max: usize) -> Vec<ScanEvent> {
        todo!()
    }
}
