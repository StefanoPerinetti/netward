//! Finestra principale: controlli di avvio, tabella dei risultati e barra di stato.
//!
//! Nessuna logica di filtro o ordinamento qui: vive tutta in `state.rs`.

use crate::state::{build_target_string, cell_text, AppState, Column, Preferences, ScanPhase};
use crate::worker::Worker;
use eframe::egui;
use egui_extras::{Column as TableColumn, TableBuilder};
use rustscan_core::target::parse_targets;
use std::time::Duration;

/// Nome mostrato nell'intestazione per ciascuna colonna.
fn column_name(col: Column) -> &'static str {
    match col {
        Column::Ip => "Ip",
        Column::Status => "Stato",
        Column::Rtt => "RTT",
        Column::Hostname => "Hostname",
        Column::Ports => "Porte",
    }
}

/// Frazione 0.0-1.0 per la barra di avanzamento; 0.0 se il totale non e noto.
fn progress_fraction(done: usize, total: usize) -> f32 {
    if total == 0 {
        0.0
    } else {
        (done as f32 / total as f32).clamp(0.0, 1.0)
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
    prefs: Preferences,
}

impl App {
    /// Crea l'app con i valori iniziali di default. Se il runtime non si
    /// crea, l'errore viene mostrato nella barra di stato senza panic.
    pub fn new() -> Self {
        let mut state = AppState::new();
        let worker = match Worker::new() {
            Ok(w) => Some(w),
            Err(e) => {
                state.status_message = format!("Impossibile avviare il runtime: {e}");
                None
            }
        };
        Self {
            state,
            worker,
            start_ip: "192.168.1.1".to_string(),
            end_ip: "192.168.1.254".to_string(),
            prefs: Preferences {
                timeout_ms: 1000,
                threads: 200,
                ports_text: "22,80,443".to_string(),
            },
        }
    }

    /// Applica gli eventi pendenti del worker allo stato, senza bloccare.
    /// Il worker viene preso in prestito temporaneo per evitare conflitti
    /// di borrow con `self.state`.
    fn poll_events(&mut self) {
        if let Some(mut worker) = self.worker.take() {
            for event in worker.poll(500) {
                self.state.apply_event(event);
            }
            self.worker = Some(worker);
        }
    }

    /// Validazione e avvio della scansione: ogni passo fallibile scrive
    /// l'errore in `status_message` senza avviare nulla.
    fn start_scan(&mut self, ctx: &egui::Context) {
        let target = build_target_string(&self.start_ip, &self.end_ip);
        let targets = match parse_targets(&target) {
            Ok(t) => t,
            Err(e) => {
                self.state.status_message = format!("Target non valido: {e}");
                return;
            }
        };
        let config = match self.prefs.to_config() {
            Ok(c) => c,
            Err(e) => {
                self.state.status_message = e;
                return;
            }
        };
        let Some(worker) = self.worker.as_mut() else {
            self.state.status_message =
                "Runtime non disponibile: riavvia l'applicazione.".to_string();
            return;
        };
        worker.start(targets, config, ctx.clone());
        self.state.begin_scan();
    }

    /// Richiede l'interruzione: il worker cancella il token e lo stato
    /// passa a Stopping (il Finished arrivera dagli eventi).
    fn stop_scan(&mut self) {
        if let Some(worker) = self.worker.as_ref() {
            worker.stop();
        }
        self.state.phase = ScanPhase::Stopping;
    }

    /// Pannello superiore: campi IP, pulsanti Avvia/Ferma e avanzamento.
    fn show_top_panel(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let phase = self.state.phase;
        let can_start = !matches!(phase, ScanPhase::Running | ScanPhase::Stopping);
        let can_stop = phase == ScanPhase::Running;
        ui.horizontal(|ui| {
            ui.label("IP iniziale:");
            ui.text_edit_singleline(&mut self.start_ip);
            ui.label("IP finale:");
            ui.text_edit_singleline(&mut self.end_ip);
            if ui
                .add_enabled(can_start, egui::Button::new("Avvia"))
                .clicked()
            {
                self.start_scan(ctx);
            }
            if ui
                .add_enabled(can_stop, egui::Button::new("Ferma"))
                .clicked()
            {
                self.stop_scan();
            }
        });
        let frac = progress_fraction(self.state.done, self.state.total);
        ui.add(egui::ProgressBar::new(frac).show_percentage());
    }

    /// Tabella centrale con righe virtualizzate sugli indici di `state.view()`.
    fn show_table(&mut self, ui: &mut egui::Ui) {
        // Copia gli indici prima di disegnare: state.view() prende &mut self.
        let view: Vec<usize> = self.state.view().to_vec();
        let columns = self.state.visible_columns.clone();
        // Il colore va letto prima: TableBuilder tiene ui borrowato mutabilmente.
        let text_color = ui.style().visuals.text_color();
        let mut table = TableBuilder::new(ui).striped(true);
        for (i, _) in columns.iter().enumerate() {
            table = if i == 0 {
                table.column(TableColumn::auto())
            } else {
                table.column(TableColumn::remainder())
            };
        }
        table
            .header(20.0, |mut header| {
                for col in &columns {
                    header.col(|ui| {
                        ui.strong(column_name(*col));
                    });
                }
            })
            .body(|body| {
                body.rows(18.0, view.len(), |mut row| {
                    let idx = view[row.index()];
                    let alive = self.state.rows[idx].is_alive();
                    let color = if alive {
                        text_color
                    } else {
                        egui::Color32::GRAY
                    };
                    for col in &columns {
                        let text = cell_text(&self.state.rows[idx], *col);
                        row.col(|ui| {
                            ui.label(egui::RichText::new(text).color(color));
                        });
                    }
                });
            });
    }

    /// Pannello inferiore: messaggio di stato, in rosso se non vuoto.
    fn show_bottom_panel(&self, ui: &mut egui::Ui) {
        let msg = &self.state.status_message;
        if msg.is_empty() {
            ui.label("");
        } else {
            ui.label(egui::RichText::new(msg).color(egui::Color32::RED));
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_events();
        if matches!(self.state.phase, ScanPhase::Running | ScanPhase::Stopping) {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            self.show_top_panel(ctx, ui);
        });
        egui::TopBottomPanel::bottom("bottom").show(ctx, |ui| {
            self.show_bottom_panel(ui);
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            self.show_table(ui);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn column_name_copre_tutte_le_colonne() {
        assert_eq!(column_name(Column::Ip), "Ip");
        assert_eq!(column_name(Column::Status), "Stato");
        assert_eq!(column_name(Column::Rtt), "RTT");
        assert_eq!(column_name(Column::Hostname), "Hostname");
        assert_eq!(column_name(Column::Ports), "Porte");
    }

    #[test]
    fn progress_fraction_valori() {
        assert_eq!(progress_fraction(0, 0), 0.0);
        assert_eq!(progress_fraction(1, 4), 0.25);
        assert_eq!(progress_fraction(4, 4), 1.0);
        // Valori fuori intervallo vengono limitati.
        assert_eq!(progress_fraction(5, 4), 1.0);
    }

    #[test]
    fn app_new_inizializza_valori_di_default() {
        let app = App::new();
        assert_eq!(app.start_ip, "192.168.1.1");
        assert_eq!(app.end_ip, "192.168.1.254");
        assert_eq!(app.prefs.timeout_ms, 1000);
        assert_eq!(app.prefs.threads, 200);
        assert_eq!(app.prefs.ports_text, "22,80,443");
        assert!(
            app.worker.is_some(),
            "il runtime deve crearsi in ambiente normale"
        );
        assert!(app.state.status_message.is_empty());
        assert_eq!(app.state.phase, ScanPhase::Idle);
    }
}
