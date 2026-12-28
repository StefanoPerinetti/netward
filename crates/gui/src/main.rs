// Nelle build release su Windows nasconde la finestra di console.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod settings;
mod state;
mod worker;

/// Icona della finestra (Dock su macOS), incorporata nel binario da
/// `assets/icon-256.rgba` (256x256 pixel RGBA a 8 bit).
fn app_icon() -> eframe::egui::IconData {
    eframe::egui::IconData {
        rgba: include_bytes!("../../../assets/icon-256.rgba").to_vec(),
        width: 256,
        height: 256,
    }
}

fn main() -> eframe::Result<()> {
    // Alza il limite di file descriptor prima di qualsiasi altra operazione:
    // un fallimento non e fatale, la scansione ridurra la concorrenza.
    let _ = netward_core::limits::raise_fd_limit();
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1000.0, 640.0])
            .with_icon(app_icon())
            // Su Linux e l'app_id (classe Wayland) che il dock abbina al file netward.desktop.
            .with_app_id("netward"),
        ..Default::default()
    };
    eframe::run_native(
        "Netward",
        options,
        Box::new(|_cc| Ok(Box::new(app::App::new()))),
    )
}

#[cfg(test)]
mod tests {
    use super::app_icon;

    #[test]
    fn icon_rgba_ha_la_dimensione_esatta() {
        let icon = app_icon();
        assert_eq!(icon.rgba.len(), (icon.width * icon.height * 4) as usize);
        assert_eq!((icon.width, icon.height), (256, 256));
    }
}
