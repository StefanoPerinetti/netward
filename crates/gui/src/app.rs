use eframe::egui;

/// Applicazione egui. In T3.3 diventera una struct con state, worker e campi di input.
pub struct App;

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.label("RustScan-IP");
        });
    }
}
