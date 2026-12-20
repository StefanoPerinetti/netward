//! Test di integrazione del binario rustscan-ip.
//!
//! Tutti i test usano solo 127.0.0.1 e porte effimere: nessuna
//! dipendenza dalla rete esterna ne da porte fisse.

use assert_cmd::Command;
use predicates::prelude::predicate;
use std::net::TcpListener;
use tempfile::tempdir;

/// Bind di un TcpListener su 127.0.0.1 con porta effimera; restituisce
/// (listener, numero di porta). Il listener va tenuto vivo per la durata
/// del test affinche la porta resti aperta.
fn open_listener() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind su porta effimera");
    let port = listener.local_addr().expect("local_addr").port();
    (listener, port)
}

/// Scansione di 127.0.0.1 con una porta effimera aperta: stdout contiene
/// l'IP e il numero di porta, exit code 0.
#[test]
fn scansione_localhost_rileva_ip_e_porta_aperta() {
    let (_listener, port) = open_listener();
    let port_str = port.to_string();
    Command::cargo_bin("rustscan-ip")
        .expect("binario compilato")
        .args(["127.0.0.1", "-p", port_str.as_str(), "-t", "500", "--quiet"])
        .assert()
        .success()
        .stdout(predicate::str::contains("127.0.0.1"))
        .stdout(predicate::str::contains(port_str.as_str()));
}

/// Export CSV: il file esiste, contiene l'intestazione CSV e la riga
/// di 127.0.0.1.
#[test]
fn export_csv_contiene_intestazione_e_riga_di_localhost() {
    let dir = tempdir().expect("tempdir");
    let out = dir.path().join("out.csv");
    let (_listener, port) = open_listener();
    let port_str = port.to_string();
    let out_str = out.to_str().expect("percorso valido");
    Command::cargo_bin("rustscan-ip")
        .expect("binario compilato")
        .args([
            "127.0.0.1",
            "-p",
            port_str.as_str(),
            "-t",
            "500",
            "--quiet",
            "-o",
            out_str,
        ])
        .assert()
        .success();
    let content = std::fs::read_to_string(&out).expect("file csv creato");
    assert!(
        content.starts_with("ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner\n"),
        "intestazione CSV: {content}"
    );
    assert!(
        content.contains("127.0.0.1"),
        "riga di 127.0.0.1: {content}"
    );
}

/// Export JSON: il file contiene un array JSON valido (inizia con '['
/// e contiene "127.0.0.1"). serde_json non e disponibile nel crate cli,
/// quindi la validazione e solo strutturale.
#[test]
fn export_json_contiene_array_e_localhost() {
    let dir = tempdir().expect("tempdir");
    let out = dir.path().join("out.json");
    let (_listener, port) = open_listener();
    let port_str = port.to_string();
    let out_str = out.to_str().expect("percorso valido");
    Command::cargo_bin("rustscan-ip")
        .expect("binario compilato")
        .args([
            "127.0.0.1",
            "-p",
            port_str.as_str(),
            "-t",
            "500",
            "--quiet",
            "-o",
            out_str,
        ])
        .assert()
        .success();
    let content = std::fs::read_to_string(&out).expect("file json creato");
    assert!(
        content.trim_start().starts_with('['),
        "array JSON: {content}"
    );
    assert!(content.contains("127.0.0.1"), "host nel JSON: {content}");
}

/// Target non valido (999.1.1.1): exit code diverso da 0 e stderr
/// contiene "errore".
#[test]
fn target_non_valido_errore_su_stderr() {
    Command::cargo_bin("rustscan-ip")
        .expect("binario compilato")
        .args(["999.1.1.1", "-t", "500", "--quiet"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("errore"));
}

/// Nessun target ne --file: exit code diverso da 0.
#[test]
fn nessun_target_ne_file_errore() {
    Command::cargo_bin("rustscan-ip")
        .expect("binario compilato")
        .assert()
        .failure();
}

/// --help: exit code 0 e stdout contiene "rustscan-ip".
#[test]
fn help_contiene_il_nome_del_binario() {
    Command::cargo_bin("rustscan-ip")
        .expect("binario compilato")
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("rustscan-ip"));
}
