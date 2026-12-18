mod app;
mod settings;
mod state;
mod worker;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default().with_inner_size([1000.0, 640.0]),
        ..Default::default()
    };
    eframe::run_native(
        "RustScan-IP",
        options,
        Box::new(|_cc| Ok(Box::new(app::App::new()))),
    )
}
