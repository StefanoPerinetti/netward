// Build script di netward-gui: su Windows incorpora l'icona e i metadati
// nel file netward-gui.exe tramite il crate winresource (dipendenza di
// build, solo per il target Windows). Su macOS e Linux non fa nulla.

fn main() {
    // Ricompila il build script se cambia l'icona (valido su ogni piattaforma)
    println!("cargo:rerun-if-changed=../../assets/icon.ico");

    #[cfg(windows)]
    windows_icon();
}

// Su Windows imposta icona e metadati dell'eseguibile.
// Il percorso dell'icona e relativo alla cartella del crate (crates/gui).
#[cfg(windows)]
fn windows_icon() {
    let mut res = winresource::WindowsResource::new();
    res.set_icon("../../assets/icon.ico");
    res.set("ProductName", "Netward");
    res.set("FileDescription", "Netward");
    if let Err(e) = res.compile() {
        eprintln!("winresource: incorporamento icona fallito: {e}");
        std::process::exit(1);
    }
}
