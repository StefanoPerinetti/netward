//! Test di integrazione del binario netward.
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
    Command::cargo_bin("netward")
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
    Command::cargo_bin("netward")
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
    Command::cargo_bin("netward")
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
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args(["999.1.1.1", "-t", "500", "--quiet"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("errore"));
}

/// Nessun target ne --file: exit code diverso da 0.
#[test]
fn nessun_target_ne_file_errore() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .assert()
        .failure();
}

/// --help: exit code 0 e stdout contiene "netward".
#[test]
fn help_contiene_il_nome_del_binario() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("netward"));
}

/// Percorso di output in una cartella inesistente: errore su una riga in
/// italiano, exit code 1 e nessuna tabella su stdout, prima di qualunque
/// scansione.
#[test]
fn output_in_cartella_inesistente_errore_prima_della_scansione() {
    let dir = tempdir().expect("tempdir");
    let out = dir.path().join("manca").join("out.csv");
    let out_str = out.to_str().expect("percorso valido");
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args(["127.0.0.1", "-p", "22", "-o", out_str, "--quiet"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("errore"))
        .stdout(predicate::str::is_empty());
}

/// Timeout pari a 0: errore su una riga e exit code 1 prima della scansione.
#[test]
fn timeout_zero_errore_prima_della_scansione() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args(["127.0.0.1", "-t", "0", "--quiet"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "il timeout deve essere almeno 1 ms",
        ));
}

/// --no-tcp-probe: la scansione completa e l'host compare nella tabella
/// (anche se morto, con --show-dead); nessuna dipendenza dalla rete esterna.
#[test]
fn no_tcp_probe_scansione_completa() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args([
            "127.0.0.1",
            "-p",
            "22",
            "-t",
            "500",
            "--quiet",
            "--no-tcp-probe",
            "--show-dead",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("127.0.0.1"));
}

/// --probe-ports con lista vuota: argomento non valido, errore su stderr
/// con messaggio in italiano e exit code 1, prima di qualunque scansione.
#[test]
fn probe_ports_vuota_errore() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args([
            "127.0.0.1",
            "-p",
            "22",
            "-t",
            "500",
            "--quiet",
            "--probe-ports",
            "",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("porte di rilevamento"))
        .stdout(predicate::str::is_empty());
}

/// Ctrl-C durante una scansione lunga: il processo esce con codice 130 e
/// il file di output e presente con almeno l'intestazione.
#[cfg(unix)]
#[test]
fn ctrl_c_esce_con_codice_130_e_salva_il_file() {
    // Il tentativo si ripete fino a 3 volte SOLO se il processo termina
    // senza codice di uscita (status.code() == None), cioe ucciso da un
    // segnale: puo accadere se SIGINT arriva prima che il processo abbia
    // installato il gestore di Ctrl-C. Se invece esce con un codice
    // diverso da 130 (per esempio 0 perche la scansione e finita prima
    // del segnale) il test fallisce subito: ripetere il tentativo
    // maschererebbe un vero difetto del programma.
    for attempt in 1..=3 {
        let dir = tempdir().expect("tempdir");
        let out = dir.path().join("out.csv");
        let out_str = out.to_str().expect("percorso valido");
        // 127.0.0.0/16 (65536 indirizzi) con --threads 1: la scansione
        // dura a lungo su ogni piattaforma (su Linux il loopback risponde
        // subito, ma 65536 host con un solo thread restano in elaborazione
        // per secondi), cosi il SIGINT arriva sempre a scansione in corso.
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_netward"))
            .args(["127.0.0.0/16", "--threads", "1", "-q", "-o", out_str])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn del binario");
        // Si attende che la scansione sia in corso, poi si invia SIGINT.
        std::thread::sleep(std::time::Duration::from_millis(1000));
        let pid = child.id().to_string();
        let _ = std::process::Command::new("kill")
            .args(["-INT", &pid])
            .status();
        let status = child.wait().expect("wait del processo");
        let code = status.code();
        if code.is_none() {
            // Ucciso da un segnale (gestore non ancora installato): riprova.
            continue;
        }
        assert_eq!(
            code,
            Some(130),
            "tentativo {attempt}: exit code atteso 130, ottenuto {code:?}"
        );
        let content = std::fs::read_to_string(&out).expect("file di output creato");
        assert!(
            content.starts_with("ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner\n"),
            "intestazione CSV: {content}"
        );
        return;
    }
    panic!("processo ucciso da un segnale in tutti e 3 i tentativi");
}

/// --retries 0: tentativi extra disattivati, la scansione di 127.0.0.1
/// completa e l'host compare nella tabella. Nessuna rete esterna.
#[test]
fn retries_zero_scansione_completa() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args(["127.0.0.1", "-p", "80", "--retries", "0", "--quiet"])
        .assert()
        .success()
        .stdout(predicate::str::contains("127.0.0.1"));
}

/// --retry-timeout 0: argomento non valido, errore su stderr con messaggio
/// in italiano e exit code 1, prima di qualunque scansione.
#[test]
fn retry_timeout_zero_errore() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args(["127.0.0.1", "-p", "80", "--retry-timeout", "0", "--quiet"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("tentativi extra"))
        .stdout(predicate::str::is_empty());
}

/// --retries 1 --retry-timeout 200 su 127.0.0.1 -p 80: la scansione
/// completa (l'host risponde subito, i tentativi extra non servono).
/// Nessuna dipendenza dalla rete esterna.
#[test]
fn retries_uno_retry_timeout_200_scansione_completa() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args([
            "127.0.0.1",
            "-p",
            "80",
            "--retries",
            "1",
            "--retry-timeout",
            "200",
            "--quiet",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("127.0.0.1"));
}

/// --no-arp: la scansione completa e l'host compare nella tabella.
/// Nessuna dipendenza dalla rete esterna.
#[test]
fn no_arp_scansione_completa() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args([
            "127.0.0.1",
            "-p",
            "22",
            "-t",
            "500",
            "--quiet",
            "--no-arp",
            "--show-dead",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("127.0.0.1"));
}

/// --arp-file con file inesistente: errore su una riga in italiano, exit
/// code 1 e nessuna tabella su stdout, prima di qualunque scansione.
#[test]
fn arp_file_inesistente_errore_prima_della_scansione() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args([
            "127.0.0.1",
            "-t",
            "500",
            "--quiet",
            "--arp-file",
            "/tmp/definitely-missing-netward-arp-file",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("errore"))
        .stdout(predicate::str::is_empty());
}

/// --arp-file con un file BSD valido: la scansione completa e l'host
/// compare nella tabella. Nessuna dipendenza dalla rete esterna.
#[test]
fn arp_file_valido_scansione_completa() {
    let dir = tempdir().expect("tempdir");
    let arp = dir.path().join("arp.txt");
    std::fs::write(
        &arp,
        "? (127.0.0.1) at 2:0:0:0:0:1 on lo0 ifscope [ethernet]\n",
    )
    .expect("scrittura file ARP");
    let arp_str = arp.to_str().expect("percorso valido");
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args([
            "127.0.0.1",
            "-p",
            "22",
            "-t",
            "500",
            "--quiet",
            "--arp-file",
            arp_str,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("127.0.0.1"));
}
