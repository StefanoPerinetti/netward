//! Test di integrazione del binario netward.
//!
//! Tutti i test usano solo 127.0.0.1 e porte effimere: nessuna
//! dipendenza dalla rete esterna ne da porte fisse.
//!
//! I test che controllano testo di stdout/stderr fissano `NETWARD_LANG=en`
//! (T7.4): cosi non dipendono dalla lingua del sistema. La lingua italiana
//! e verificata dai test dedicati su `--lang` e `NETWARD_LANG=it`.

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
        .env("NETWARD_LANG", "en")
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
        .env("NETWARD_LANG", "en")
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
        .env("NETWARD_LANG", "en")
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
/// contiene il prefisso "error" (T7.4, lingua inglese forzata).
#[test]
fn target_non_valido_errore_su_stderr() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .env("NETWARD_LANG", "en")
        .args(["999.1.1.1", "-t", "500", "--quiet"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("error"));
}

/// Nessun target ne --file: exit code diverso da 0.
#[test]
fn nessun_target_ne_file_errore() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .env("NETWARD_LANG", "en")
        .assert()
        .failure();
}

/// --help: exit code 0 e stdout contiene "netward".
#[test]
fn help_contiene_il_nome_del_binario() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .env("NETWARD_LANG", "en")
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("netward"));
}

/// Percorso di output in una cartella inesistente: errore su una riga,
/// exit code 1 e nessuna tabella su stdout, prima di qualunque scansione.
#[test]
fn output_in_cartella_inesistente_errore_prima_della_scansione() {
    let dir = tempdir().expect("tempdir");
    let out = dir.path().join("manca").join("out.csv");
    let out_str = out.to_str().expect("percorso valido");
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .env("NETWARD_LANG", "en")
        .args(["127.0.0.1", "-p", "22", "-o", out_str, "--quiet"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("error"))
        .stdout(predicate::str::is_empty());
}

/// Timeout pari a 0: errore su una riga e exit code 1 prima della scansione.
#[test]
fn timeout_zero_errore_prima_della_scansione() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .env("NETWARD_LANG", "en")
        .args(["127.0.0.1", "-t", "0", "--quiet"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("timeout must be at least 1 ms"));
}

/// --no-tcp-probe: la scansione completa e l'host compare nella tabella
/// (anche se morto, con --show-dead); nessuna dipendenza dalla rete esterna.
#[test]
fn no_tcp_probe_scansione_completa() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .env("NETWARD_LANG", "en")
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
/// e exit code 1, prima di qualunque scansione.
#[test]
fn probe_ports_vuota_errore() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .env("NETWARD_LANG", "en")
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
        .stderr(predicate::str::contains("detection ports"))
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
            .env("NETWARD_LANG", "en")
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
        .env("NETWARD_LANG", "en")
        .args(["127.0.0.1", "-p", "80", "--retries", "0", "--quiet"])
        .assert()
        .success()
        .stdout(predicate::str::contains("127.0.0.1"));
}

/// --retry-timeout 0: argomento non valido, errore su stderr e exit code 1,
/// prima di qualunque scansione.
#[test]
fn retry_timeout_zero_errore() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .env("NETWARD_LANG", "en")
        .args(["127.0.0.1", "-p", "80", "--retry-timeout", "0", "--quiet"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("retry timeout"))
        .stdout(predicate::str::is_empty());
}

/// --retries 1 --retry-timeout 200 su 127.0.0.1 -p 80: la scansione
/// completa (l'host risponde subito, i tentativi extra non servono).
/// Nessuna dipendenza dalla rete esterna.
#[test]
fn retries_uno_retry_timeout_200_scansione_completa() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .env("NETWARD_LANG", "en")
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
        .env("NETWARD_LANG", "en")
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

/// --arp-file con file inesistente: errore su una riga, exit code 1 e
/// nessuna tabella su stdout, prima di qualunque scansione.
#[test]
fn arp_file_inesistente_errore_prima_della_scansione() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .env("NETWARD_LANG", "en")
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
        .stderr(predicate::str::contains("error"))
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
        .env("NETWARD_LANG", "en")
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

/// `--arp-file -` with empty stdin: exit code 1, like the other validation
/// errors (invalid timeout, missing ARP file), and the translated message,
/// before any scan (T8.4-ter).
#[test]
fn arp_file_dash_empty_stdin_exits_with_code_1_en() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .env("NETWARD_LANG", "en")
        .args(["127.0.0.1", "-t", "500", "--quiet", "--arp-file", "-"])
        .write_stdin("")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("empty"))
        .stdout(predicate::str::is_empty());
}

/// Same as above in Italian (NETWARD_LANG=it).
#[test]
fn arp_file_dash_empty_stdin_exits_with_code_1_it() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .env("NETWARD_LANG", "it")
        .args(["127.0.0.1", "-t", "500", "--quiet", "--arp-file", "-"])
        .write_stdin("")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("vuota"))
        .stdout(predicate::str::is_empty());
}

/// `--arp-file -` with a valid table on stdin: the scan completes and the
/// MAC from the input table appears in the output. Deterministic: 127.0.0.1
/// always answers on the loopback and the inline table replaces the system
/// one, so no external network is involved.
#[test]
fn arp_file_dash_valid_stdin_shows_mac_from_input() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .env("NETWARD_LANG", "en")
        .args([
            "127.0.0.1",
            "-p",
            "22",
            "-t",
            "500",
            "--quiet",
            "--arp-file",
            "-",
        ])
        .write_stdin("? (127.0.0.1) at 2:0:0:0:0:1 on lo0 ifscope [ethernet]\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("127.0.0.1"))
        .stdout(predicate::str::contains("02:00:00:00:00:01"));
}

/// --lang it (T7.4): il messaggio di errore su un target non valido e in
/// italiano, con il prefisso "errore:".
#[test]
fn lang_it_mostra_un_messaggio_italiano() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args(["999.1.1.1", "--lang", "it", "-t", "500", "--quiet"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("errore:"))
        .stderr(predicate::str::contains("non e un indirizzo IPv4 valido"));
}

/// NETWARD_LANG=it (T7.4): idem, la variabile d'ambiente sceglie
/// l'italiano senza bisogno di --lang.
#[test]
fn netward_lang_it_mostra_un_messaggio_italiano() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .env("NETWARD_LANG", "it")
        .args(["999.1.1.1", "-t", "500", "--quiet"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("errore:"))
        .stderr(predicate::str::contains("non e un indirizzo IPv4 valido"));
}

/// --lang xx (T7.4): codice lingua sconosciuto, exit code 2 e il messaggio
/// nomina le lingue disponibili.
#[test]
fn lang_xx_esce_con_codice_2_e_nomina_le_lingue() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args(["--lang", "xx", "127.0.0.1"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("xx"))
        .stderr(predicate::str::contains("en, it"));
}

/// --lang ripetuto (T7.4): con piu occorrenze vale l'ultima (qui "it"
/// dopo "en"): il messaggio e in italiano.
#[test]
fn langripetuto_vale_lultima_occorrenza() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args([
            "999.1.1.1",
            "--lang",
            "en",
            "--lang",
            "it",
            "-t",
            "500",
            "--quiet",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("non e un indirizzo IPv4 valido"));
}

/// --help --lang it (T7.4): l'aiuto e in italiano.
#[test]
fn help_con_lang_it_e_in_italiano() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args(["--help", "--lang", "it"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Scanner di rete in stile Angry IP Scanner",
        ))
        .stdout(predicate::str::contains("Target: IP, range"));
}

/// --help --lang en (T7.4): l'aiuto e in inglese.
#[test]
fn help_con_lang_en_e_in_inglese() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args(["--help", "--lang", "en"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Angry IP Scanner-style network scanner",
        ))
        .stdout(predicate::str::contains("Target: IP, range"));
}

/// --help --lang it (T7.4-bis): il titolo "Usage", il titolo della sezione
/// "Options" e le voci di -h/--help e -V/--version sono in italiano.
#[test]
fn help_it_contiene_titoli_e_voci_tradotte() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args(["--help", "--lang", "it"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Uso:"))
        .stdout(predicate::str::contains("Opzioni:"))
        .stdout(predicate::str::contains("Mostra l'aiuto"))
        .stdout(predicate::str::contains("Mostra la versione"));
}

/// --help --lang en (T7.4-bis): il titolo "Usage", il titolo della sezione
/// "Options" e le voci di -h/--help e -V/--version sono in inglese.
#[test]
fn help_en_contiene_titoli_e_voci_inglesi() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .args(["--help", "--lang", "en"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Usage:"))
        .stdout(predicate::str::contains("Options:"))
        .stdout(predicate::str::contains("Print help"))
        .stdout(predicate::str::contains("Print version"));
}

/// -V (T7.4-bis): stampa "netward" e la versione, exit code 0.
#[test]
fn version_stampa_netward_e_la_versione() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .arg("-V")
        .assert()
        .success()
        .stdout(predicate::str::contains("netward"))
        .stdout(predicate::str::contains(env!("CARGO_PKG_VERSION")));
}

/// -h (T7.4-bis): esce con codice 0 come --help.
#[test]
fn help_corto_h_esce_con_codice_0() {
    Command::cargo_bin("netward")
        .expect("binario compilato")
        .arg("-h")
        .assert()
        .success();
}
