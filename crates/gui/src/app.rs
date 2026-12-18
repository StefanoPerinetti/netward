//! Finestra principale: controlli di avvio, tabella dei risultati e barra di stato.
//!
//! Nessuna logica di filtro o ordinamento qui: vive tutta in `state.rs`.

use crate::state::{
    build_target_string, cell_text, AppState, Column, Preferences, ScanPhase, SortDir,
};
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

/// Colonne in ordine canonico: usato dal menu "Colonne" e per reinserire
/// una colonna nella posizione corretta quando la si mostra di nuovo.
const ALL_COLUMNS: [Column; 5] = [
    Column::Ip,
    Column::Status,
    Column::Rtt,
    Column::Hostname,
    Column::Ports,
];

/// Stringa descrittiva delle colonne visibili: entra nell'id della tabella
/// cosi ogni combinazione di colonne ricorda le proprie larghezze.
fn columns_signature(columns: &[Column]) -> String {
    columns
        .iter()
        .map(|c| column_name(*c))
        .collect::<Vec<_>>()
        .join(",")
}

/// Mostra/annulla una colonna in `visible_columns`, mantenendo l'ordine
/// canonico. Almeno una colonna resta sempre visibile.
fn toggle_column(visible: &mut Vec<Column>, col: Column) {
    if let Some(pos) = visible.iter().position(|&c| c == col) {
        if visible.len() > 1 {
            visible.remove(pos);
        }
    } else {
        visible.push(col);
    }
    visible.sort_by_key(|c| {
        ALL_COLUMNS
            .iter()
            .position(|&a| a == *c)
            .unwrap_or(usize::MAX)
    });
}

/// Definizione della colonna: larghezza iniziale e minima ragionevole.
/// Le larghezze restano in memoria per la sessione (il salvataggio su file
/// e in Fase 4); la persistenza tra le combinazioni di colonne passa
/// dall'id della tabella.
fn column_def(col: Column) -> TableColumn {
    match col {
        Column::Ip => TableColumn::initial(130.0).at_least(60.0),
        Column::Status => TableColumn::initial(70.0).at_least(50.0),
        Column::Rtt => TableColumn::initial(80.0).at_least(50.0),
        Column::Hostname => TableColumn::initial(220.0).at_least(80.0),
        Column::Ports => TableColumn::remainder().at_least(80.0),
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
    /// Buffer locale del campo di ricerca: allineato a `state.text_filter`
    /// a ogni frame tramite `set_text_filter`.
    search_text: String,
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
            search_text: String::new(),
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

    /// Barra dei filtri: checkbox "Solo host vivi", ricerca testo e menu
    /// "Colonne" per mostrare/nascondere le colonne (almeno una resta
    /// sempre visibile).
    fn show_filter_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let mut only_alive = self.state.only_alive;
            if ui.checkbox(&mut only_alive, "Solo host vivi").changed() {
                self.state.set_only_alive(only_alive);
            }
            ui.label("Cerca:");
            ui.text_edit_singleline(&mut self.search_text);
            if self.search_text != self.state.text_filter {
                self.state.set_text_filter(self.search_text.clone());
            }
            ui.menu_button("Colonne", |ui| {
                let only_one = self.state.visible_columns.len() <= 1;
                for &col in ALL_COLUMNS.iter() {
                    let mut visible = self.state.visible_columns.contains(&col);
                    // Almeno una colonna resta sempre visibile.
                    let enabled = visible || !only_one;
                    if ui
                        .add_enabled(enabled, egui::Checkbox::new(&mut visible, column_name(col)))
                        .changed()
                    {
                        toggle_column(&mut self.state.visible_columns, col);
                    }
                }
            });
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
        // Clic sull'intestazione raccolto qui e applicato dopo la tabella,
        // per non borroware state mutabilmente dentro la closure.
        let mut sort_click: Option<Column> = None;
        let mut table = TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .id_salt(format!("results:{}", columns_signature(&columns)));
        for &col in &columns {
            table = table.column(column_def(col));
        }
        table
            .header(20.0, |mut header| {
                for &col in &columns {
                    header.col(|ui| {
                        // ASCII puro: il font predefinito di egui non contiene
                        // frecce Unicode (mostrerebbe un quadratino vuoto).
                        let arrow = match sort {
                            Some((c, SortDir::Asc)) if c == col => " ^",
                            Some((c, SortDir::Desc)) if c == col => " v",
                            _ => "",
                        };
                        let title = format!("{}{arrow}", column_name(col));
                        if ui.add(egui::Button::new(title).frame(false)).clicked() {
                            sort_click = Some(col);
                        }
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
                    for &col in &columns {
                        let text = cell_text(&self.state.rows[idx], col);
                        row.col(|ui| {
                            ui.label(egui::RichText::new(text).color(color));
                        });
                    }
                });
            });
        if let Some(col) = sort_click {
            self.state.toggle_sort(col);
        }
    }

    /// Pannello inferiore: conteggio "Mostrati X di Y" e messaggio di stato,
    /// in rosso se non vuoto.
    fn show_bottom_panel(&mut self, ui: &mut egui::Ui) {
        let shown = self.state.view().len();
        let total = self.state.rows.len();
        ui.horizontal(|ui| {
            ui.label(format!("Mostrati {shown} di {total}"));
            ui.separator();
            let msg = &self.state.status_message;
            if msg.is_empty() {
                ui.label("");
            } else {
                ui.label(egui::RichText::new(msg).color(egui::Color32::RED));
            }
        });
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
            self.show_filter_bar(ui);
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

    #[test]
    fn toggle_column_mantiene_ordine_canonico_e_al_meno_una() {
        let mut vis = vec![
            Column::Ip,
            Column::Status,
            Column::Rtt,
            Column::Hostname,
            Column::Ports,
        ];
        toggle_column(&mut vis, Column::Rtt);
        assert_eq!(
            vis,
            vec![Column::Ip, Column::Status, Column::Hostname, Column::Ports]
        );
        // Ri-mostrata: rientra nella posizione canonica, non in coda.
        toggle_column(&mut vis, Column::Rtt);
        assert_eq!(
            vis,
            vec![
                Column::Ip,
                Column::Status,
                Column::Rtt,
                Column::Hostname,
                Column::Ports
            ]
        );
        // Almeno una colonna resta sempre visibile.
        let mut one = vec![Column::Ip];
        toggle_column(&mut one, Column::Ip);
        assert_eq!(one, vec![Column::Ip]);
    }

    #[test]
    fn app_new_cerca_vuota() {
        let app = App::new();
        assert!(app.search_text.is_empty());
        assert!(app.state.text_filter.is_empty());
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
