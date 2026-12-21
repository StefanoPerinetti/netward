mod app;
mod settings;
mod state;
mod worker;

fn main() -> eframe::Result<()> {
    // Alza il limite di file descriptor prima di qualsiasi altra operazione:
    // un fallimento non e fatale, la scansione ridurra la concorrenza.
    let _ = rustscan_core::limits::raise_fd_limit();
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
