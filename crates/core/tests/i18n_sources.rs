//! Test di integrazione (T7.8): ogni chiave di traduzione usata
//! letteralmente nei sorgenti del workspace esiste in `en.toml` e in
//! `it.toml` (vedi `docs/I18N.md`, sezione "Controlli automatici").
//!
//! Il test legge tutti i file `.rs` sotto `crates/*/src`, estrae le chiavi
//! letterali dalle chiamate `tr`, `tr_args`, `tr_in` e `tr_args_in` (con o
//! senza prefisso `i18n::`) e le confronta con i file di traduzione.
//!
//! Vengono saltati:
//! - i commenti `//` e `///`;
//! - i moduli `#[cfg(test)]`: il codice di test usa di proposito chiavi
//!   inesistenti per verificare il ripiego (vedi
//!   `chiave_mancante_ripiego_sull_inglese_poi_la_chiave` in `i18n.rs`),
//!   e non sono errori di traduzione;
//! - le chiavi composte a runtime (variabili, `format!(...)`): non sono
//!   letterali e sono gia coperte da test dedicati.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Nomi delle funzioni di traduzione e indice dell'argomento della chiave
/// letterale (0-based): per `tr`/`tr_args` e il primo argomento, per
/// `tr_in`/`tr_args_in` e il secondo (il primo e la lingua).
const TRANSLATE_FUNCS: &[(&str, usize)] =
    &[("tr", 0), ("tr_args", 0), ("tr_in", 1), ("tr_args_in", 1)];

/// Prefisso delle chiavi di prova del modulo i18n (si tolgono in T7.10).
const SELFTEST_PREFIX: &str = "i18n_selftest_";

/// Cartella dei crate del workspace: il crate `core` sta in `crates/core`,
/// quindi `env!("CARGO_MANIFEST_DIR") + "/.."` e la cartella `crates`.
fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// Percorso del file di traduzione di una lingua.
fn locale_path(code: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("locales")
        .join(format!("{code}.toml"))
}

/// Carica una tabella di traduzione (chiave -> valore) dal file TOML.
fn load_table(code: &str) -> HashMap<String, String> {
    let path = locale_path(code);
    let content = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("file {} non leggibile: {e}", path.display()));
    toml::from_str(&content)
        .unwrap_or_else(|e| panic!("TOML non valido in {}: {e}", path.display()))
}

/// True se `b` e un carattere di un identificatore Rust.
fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Ricorre `dir` e raccoglie tutti i file `.rs` (in ordine stabile).
fn collect_rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<std::fs::DirEntry> = entries.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.path());
    for entry in entries {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            collect_rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Tutti i file `.rs` sotto `crates/*/src`.
fn source_files() -> Vec<PathBuf> {
    let crates = crates_dir();
    let Ok(entries) = std::fs::read_dir(&crates) else {
        panic!("cartella {} non trovata", crates.display());
    };
    let mut crate_dirs: Vec<PathBuf> = entries.filter_map(|e| e.ok()).map(|e| e.path()).collect();
    crate_dirs.sort();
    let mut files = Vec::new();
    for crate_dir in crate_dirs {
        let src = crate_dir.join("src");
        if src.is_dir() {
            collect_rust_files(&src, &mut files);
        }
    }
    files
}
/// Se in `pos` c'e l'attributo `#[cfg(test)]`, salta l'intero modulo di test
/// che segue (corpo tra graffe bilanciate) e restituisce la posizione dopo la
/// graffa chiusa; altrimenti restituisce `pos` invariata.
fn skip_test_module(source: &str, pos: usize) -> usize {
    const ATTR: &str = "#[cfg(test)]";
    if !source[pos..].starts_with(ATTR) {
        return pos;
    }
    let bytes = source.as_bytes();
    let mut i = pos + ATTR.len();
    // La prima "{" dopo l'attributo apre il corpo del modulo: tra
    // l'attributo e il corpo c'e solo la dichiarazione `mod nome`.
    while i < bytes.len() && bytes[i] != b'{' {
        i += 1;
    }
    if i >= bytes.len() {
        return bytes.len();
    }
    let mut depth = 1i32; // la "{" del corpo e gia aperta
    i += 1;
    let mut in_string = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                in_string = true;
                i += 1;
            }
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    bytes.len()
}
/// Se l'intervallo `src[start..end]` (trimmato) e una singola stringa
/// letterale completa, ne restituisce il contenuto (con escape risolti) e
/// l'offset di byte della `"` iniziale; altrimenti `None`.
fn literal_at(src: &str, start: usize, end: usize) -> Option<(String, usize)> {
    let slice = &src[start..end];
    let lead = slice.len() - slice.trim_start().len();
    let quote = start + lead;
    let bytes = src.as_bytes();
    if quote >= end || bytes[quote] != b'"' {
        return None;
    }
    // Cerca la virgoletta di chiusura (non preceduta da backslash).
    let mut i = quote + 1;
    let mut escaped = false;
    while i < end {
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            break;
        }
        i += 1;
    }
    if i >= end {
        return None; // stringa non chiusa
    }
    // Dopo la chiusura non deve esserci altro contenuto (niente
    // concatenazioni o espressioni): e una sola stringa letterale.
    if !src[i + 1..end].trim().is_empty() {
        return None;
    }
    let mut content = String::new();
    let mut chars = src[quote + 1..i].chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                content.push(next);
            }
        } else {
            content.push(c);
        }
    }
    Some((content, quote))
}
/// Dopo la `(` di una chiamata, restituisce la stringa letterale dell'argomento
/// `index` (0-based), se e una stringa letterale, con l'offset di byte
/// nell'input. Le chiavi composte a runtime (variabili, `format!`, ...) non
/// sono letterali: vengono saltate (`None`).
fn literal_arg(src: &str, index: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut depth = 0i32;
    let mut in_string = false;
    let mut escaped = false;
    let mut arg_index = 0usize;
    let mut arg_start = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                in_string = true;
                i += 1;
            }
            b'(' | b'[' | b'{' => {
                depth += 1;
                i += 1;
            }
            b')' | b']' | b'}' => {
                if depth == 0 {
                    // Chiusura della chiamata: l'argomento corrente e l'ultimo.
                    if arg_index == index {
                        return literal_at(src, arg_start, i);
                    }
                    return None;
                }
                depth -= 1;
                i += 1;
            }
            b',' if depth == 0 => {
                if arg_index == index {
                    return literal_at(src, arg_start, i);
                }
                arg_index += 1;
                arg_start = i + 1;
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    // Chiamata non chiusa (impossibile nei sorgenti validi): ultimo argomento.
    if arg_index == index {
        return literal_at(src, arg_start, bytes.len());
    }
    None
}
/// Estrae da `source` le chiavi letterali delle chiamate di traduzione, con
/// l'offset di byte della stringa letterale. Salta commenti `//`/`///` e
/// moduli `#[cfg(test)]`.
fn extract_keys(source: &str) -> Vec<(String, usize)> {
    let bytes = source.as_bytes();
    let mut keys = Vec::new();
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        // Commento di riga (`//` e `///`): salta fino a fine riga.
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Modulo di test: salta l'intero corpo.
        if b == b'#' && source[i..].starts_with("#[cfg(test)]") {
            i = skip_test_module(source, i);
            continue;
        }
        // Chiamata di traduzione con chiave letterale?
        for &(name, key_arg) in TRANSLATE_FUNCS {
            let end = i + name.len();
            if end < bytes.len()
                && &bytes[i..end] == name.as_bytes()
                && bytes[end] == b'('
                && (i == 0 || !is_ident_byte(bytes[i - 1]))
            {
                if let Some((key, offset)) = literal_arg(&source[end + 1..], key_arg) {
                    keys.push((key, end + 1 + offset));
                }
                break;
            }
        }
        i += 1;
    }
    keys
}

/// Numero di riga (1-based) che contiene l'offset di byte indicato.
fn line_of(source: &str, offset: usize) -> usize {
    source[..offset].matches('\n').count() + 1
}
/// Ogni chiave letterale usata nei sorgenti esiste in `en.toml` e in
/// `it.toml`. Il messaggio di errore riporta la chiave, il file che la usa
/// e la riga.
#[test]
fn ogni_chiave_usata_nei_sorgenti_esiste_nelle_lingue() {
    let en = load_table("en");
    let it = load_table("it");
    let mut missing: Vec<String> = Vec::new();
    let mut total_keys = 0usize;
    let mut files_with_keys = 0usize;
    for file in source_files() {
        let source = std::fs::read_to_string(&file)
            .unwrap_or_else(|e| panic!("file {} non leggibile: {e}", file.display()));
        let keys = extract_keys(&source);
        if !keys.is_empty() {
            files_with_keys += 1;
        }
        for (key, offset) in keys {
            total_keys += 1;
            let line = line_of(&source, offset);
            if !en.contains_key(&key) {
                missing.push(format!(
                    "{key} (manca in en.toml) in {} (riga {line})",
                    file.display()
                ));
            } else if !it.contains_key(&key) {
                missing.push(format!(
                    "{key} (manca in it.toml) in {} (riga {line})",
                    file.display()
                ));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "chiavi di traduzione usate nei sorgenti ma assenti dai file:\n{}",
        missing.join("\n")
    );
    // Riepilogo per il report (visibile con `cargo test -- --nocapture`).
    eprintln!("i18n_sources: {total_keys} chiavi letterali in {files_with_keys} file");
}

/// Igiene delle chiavi in `en.toml`: nessuna ha valore uguale alla chiave
/// stessa (segno di una traduzione dimenticata) e nessuna contiene maiuscole
/// o spazi. Le chiavi `i18n_selftest_*` sono segnaposto di prova (si tolgono
/// in T7.10) e vengono saltate.
#[test]
fn le_chiavi_di_en_toml_sono_valide() {
    let en = load_table("en");
    let mut problems: Vec<String> = Vec::new();
    for (key, value) in &en {
        if key.starts_with(SELFTEST_PREFIX) {
            continue;
        }
        if value == key {
            problems.push(format!(
                "valore uguale alla chiave (traduzione dimenticata?): {key}"
            ));
        }
        if key.chars().any(|c| c.is_uppercase()) {
            problems.push(format!("chiave con maiuscole: {key}"));
        }
        if key.contains(' ') {
            problems.push(format!("chiave con spazi: {key}"));
        }
    }
    assert!(
        problems.is_empty(),
        "problemi nelle chiavi di en.toml:\n{}",
        problems.join("\n")
    );
}
