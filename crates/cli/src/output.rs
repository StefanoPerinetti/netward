use crate::args::OutFormat;
use comfy_table::Table;
use netward_core::{
    export::{export, ExportFormat},
    i18n,
    result::{FetchValue, HostResult},
};
use std::io::Write;
use std::path::Path;
use std::time::Duration;

/// Intestazioni delle colonne della tabella dei risultati.
const HEADERS: [&str; 8] = [
    "IP",
    "Stato",
    "RTT (ms)",
    "Hostname",
    "Porte aperte",
    "MAC",
    "Vendor",
    "Banner",
];

/// Valore mostrato nelle celle quando il dato non e disponibile.
const EMPTY: &str = "-";

/// Lunghezza massima del banner nella tabella: oltre questa soglia il testo
/// viene troncato e seguito da "...".
const BANNER_MAX: usize = 40;

/// Indice a partire dal quale le colonne sono opzionali (MAC, Vendor,
/// Banner): vengono omesse dalla tabella se vuote in tutte le righe.
const OPTIONAL_FROM: usize = 5;

/// Costruisce le righe della tabella (IP, Stato, RTT, Hostname, Porte, MAC,
/// Vendor, Banner). Di default include solo gli host vivi; con `show_dead`
/// anche i morti.
pub fn format_rows(results: &[HostResult], show_dead: bool) -> Vec<Vec<String>> {
    results
        .iter()
        .filter(|result| show_dead || result.is_alive())
        .map(row_for)
        .collect()
}

/// Una riga per host: IP, Stato, RTT (ms), Hostname, Porte aperte, MAC,
/// Vendor, Banner. Lo stato e "vivo", "morto" oppure "errore" (ping in
/// errore di risorse).
fn row_for(result: &HostResult) -> Vec<String> {
    let stato = if result.is_alive() {
        "vivo"
    } else if ping_error(result) {
        "errore"
    } else {
        "morto"
    };
    vec![
        result.ip.to_string(),
        stato.to_string(),
        rtt_cell(result),
        hostname_cell(result),
        ports_cell(result),
        mac_cell(result),
        vendor_cell(result),
        banner_cell(result),
    ]
}

/// True se il fetcher "ping" ha riportato un errore.
fn ping_error(result: &HostResult) -> bool {
    matches!(result.values.get("ping"), Some(FetchValue::Error(_)))
}

/// RTT in millisecondi; "-" se il ping non ha riportato Alive.
fn rtt_cell(result: &HostResult) -> String {
    match result.values.get("ping") {
        Some(FetchValue::Alive { rtt_ms }) => rtt_ms.to_string(),
        _ => EMPTY.to_string(),
    }
}

/// Hostname risolto; "-" se assente o non risolto.
fn hostname_cell(result: &HostResult) -> String {
    match result.values.get("hostname") {
        Some(FetchValue::Hostname(Some(name))) => name.clone(),
        _ => EMPTY.to_string(),
    }
}

/// Porte aperte separate da virgola; "-" se nessuna o assente.
fn ports_cell(result: &HostResult) -> String {
    match result.values.get("ports") {
        Some(FetchValue::OpenPorts(ports)) if !ports.is_empty() => ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<String>>()
            .join(","),
        _ => EMPTY.to_string(),
    }
}

/// MAC dell'host; "-" se non disponibile.
fn mac_cell(result: &HostResult) -> String {
    text_cell(result, "mac")
}

/// Vendor del MAC; "-" se non disponibile. I valori neutri noti del core
/// (T7.2) vengono tradotti solo per la visualizzazione (vedi
/// `i18n::localize_value`); l'export scrive il valore neutro.
fn vendor_cell(result: &HostResult) -> String {
    i18n::localize_value(&text_cell(result, "vendor")).into_owned()
}

/// Banner del servizio; "-" se non disponibile. Un testo piu lungo di
/// `BANNER_MAX` caratteri viene troncato e seguito da "...".
fn banner_cell(result: &HostResult) -> String {
    match result.values.get("banner") {
        Some(FetchValue::Text(text)) => truncate(text, BANNER_MAX),
        _ => EMPTY.to_string(),
    }
}

/// Testo di un fetcher; "-" se assente, non disponibile o in errore.
fn text_cell(result: &HostResult, key: &str) -> String {
    match result.values.get(key) {
        Some(FetchValue::Text(text)) => text.clone(),
        _ => EMPTY.to_string(),
    }
}

/// Tronca `text` a `max` caratteri (contati per carattere, non per byte);
/// se il testo e piu lungo aggiunge "..." in coda.
fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let head: String = text.chars().take(max).collect();
        format!("{head}...")
    }
}

/// True se l'errore indica una pipe di stdout chiusa dal lettore (es.
/// `comando | head`): in tal caso non si deve andare in panic ne stampare
/// messaggi, si esce normalmente.
pub fn is_broken_pipe(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::BrokenPipe
}

/// Stampa la tabella dei risultati su stdout. Le colonne opzionali (MAC,
/// Vendor, Banner) vuote in tutte le righe non vengono mostrate, cosi su un
/// Mac dove il MAC non e disponibile la tabella resta leggibile.
/// Restituisce false se la scrittura fallisce perche la pipe di stdout e
/// stata chiusa (BrokenPipe): in quel caso il chiamante deve uscire con
/// codice 0 senza messaggi ne panic.
pub fn print_table(results: &[HostResult], show_dead: bool) -> bool {
    let (headers, rows) = drop_empty_optional_columns(
        HEADERS.iter().map(|&header| header.to_string()).collect(),
        format_rows(results, show_dead),
    );
    let mut table = Table::new();
    table.set_header(headers);
    for row in rows {
        table.add_row(row);
    }
    let mut stdout = std::io::stdout().lock();
    match writeln!(stdout, "{table}").and_then(|()| stdout.flush()) {
        Ok(()) => true,
        Err(e) if is_broken_pipe(&e) => false,
        Err(e) => {
            // Altro errore di scrittura: lo si riporta su stderr e la
            // scansione continua normalmente.
            eprintln!("errore scrivendo su stdout: {e}");
            true
        }
    }
}

/// Rimuove da `headers` e `rows` le colonne opzionali (indice >= 5: MAC,
/// Vendor, Banner) che contengono `EMPTY` ("-") in tutte le righe. E una
/// funzione pura: le prime 5 colonne non vengono mai toccate e l'ordine
/// delle colonne rimanenti e preservato. Se non ci sono righe, tutte le
/// colonne opzionali sono considerate vuote e rimosse.
pub fn drop_empty_optional_columns(
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
) -> (Vec<String>, Vec<Vec<String>>) {
    let mut keep = vec![true; headers.len()];
    for (index, slot) in keep.iter_mut().enumerate().skip(OPTIONAL_FROM) {
        let all_empty = rows
            .iter()
            .all(|row| row.get(index).map(String::as_str) == Some(EMPTY));
        *slot = !all_empty;
    }
    let headers = headers
        .into_iter()
        .zip(&keep)
        .filter(|(_, keep)| **keep)
        .map(|(header, _)| header)
        .collect();
    let rows = rows
        .into_iter()
        .map(|row| {
            row.into_iter()
                .zip(&keep)
                .filter(|(_, keep)| **keep)
                .map(|(cell, _)| cell)
                .collect()
        })
        .collect();
    (headers, rows)
}

/// Stampa su stderr il riepilogo finale: "N host vivi su M scansionati in X.Xs".
/// Se almeno un host ha un valore in errore, la segue la riga di riepilogo
/// degli host non verificati (vedi `error_summary_line`).
pub fn print_summary(results: &[HostResult], elapsed: Duration) {
    let alive = results.iter().filter(|result| result.is_alive()).count();
    let total = results.len();
    eprintln!(
        "{alive} host vivi su {total} scansionati in {:.1}s",
        elapsed.as_secs_f64()
    );
    if let Some(line) = error_summary_line(results) {
        eprintln!("{line}");
    }
}

/// Conta gli host in cui almeno un valore e `FetchValue::Error`. E una
/// funzione pura: non modifica i risultati e non dipende da I/O.
pub fn error_count(results: &[HostResult]) -> usize {
    results
        .iter()
        .filter(|result| {
            result
                .values
                .values()
                .any(|value| matches!(value, FetchValue::Error(_)))
        })
        .count()
}

/// Riga di riepilogo per gli host con errori di risorse; `None` se nessun
/// host e in errore (il messaggio non viene mostrato).
pub fn error_summary_line(results: &[HostResult]) -> Option<String> {
    let count = error_count(results);
    if count == 0 {
        None
    } else {
        Some(format!(
            "{count} host non verificati per errori di risorse (troppi file aperti?): abbassa --threads o alza ulimit -n."
        ))
    }
}

/// Avviso di concorrenza ridotta per il limite di file aperti; `None` se
/// `effective` non e inferiore a `threads` (nessun avviso necessario).
pub fn concurrency_warning(threads: usize, effective: usize, limit: u64) -> Option<String> {
    if effective < threads {
        Some(format!(
            "Concorrenza ridotta da {threads} a {effective} per il limite di file aperti ({limit}): usa ulimit -n."
        ))
    } else {
        None
    }
}

/// Determina il formato di export da usare per il file di output.
/// Se `format` e presente (opzione --format) ha la priorita; altrimenti
/// il formato viene dedotto dall'estensione del percorso (.csv, .json,
/// .txt, senza distinzione tra maiuscole e minuscole). Errore se
/// l'estensione e sconosciuta o assente e --format non e stato indicato.
pub fn detect_format(path: &Path, format: Option<OutFormat>) -> anyhow::Result<ExportFormat> {
    if let Some(format) = format {
        return Ok(match format {
            OutFormat::Csv => ExportFormat::Csv,
            OutFormat::Json => ExportFormat::Json,
            OutFormat::Txt => ExportFormat::Txt,
        });
    }
    let extension = path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_ascii_lowercase())
        .unwrap_or_default();
    match extension.as_str() {
        "csv" => Ok(ExportFormat::Csv),
        "json" => Ok(ExportFormat::Json),
        "txt" => Ok(ExportFormat::Txt),
        _ => anyhow::bail!(
            "estensione sconosciuta per {}: usare --format (csv, json, txt)",
            path.display()
        ),
    }
}

/// Crea il file di output e ci scrive i risultati nel formato indicato
/// tramite netward_core::export::export; al termine stampa su stderr
/// "Salvato: <percorso>".
pub fn save_results(
    results: &[HostResult],
    format: ExportFormat,
    path: &Path,
) -> anyhow::Result<()> {
    let mut file = std::fs::File::create(path)
        .map_err(|e| anyhow::anyhow!("impossibile creare {}: {e}", path.display()))?;
    export(results, format, &mut file).map_err(|e| anyhow::anyhow!("export non riuscito: {e}"))?;
    eprintln!("Salvato: {}", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    /// Costruisce un HostResult con i valori indicati (chiave = nome fetcher).
    fn result(ip: [u8; 4], values: Vec<(&str, FetchValue)>) -> HostResult {
        HostResult {
            ip: IpAddr::from(Ipv4Addr::from(ip)),
            values: values
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        }
    }

    #[test]
    fn host_vivo_con_hostname_e_porte() {
        let results = vec![result(
            [10, 0, 0, 1],
            vec![
                ("ping", FetchValue::Alive { rtt_ms: 12 }),
                (
                    "hostname",
                    FetchValue::Hostname(Some("host.local".to_string())),
                ),
                ("ports", FetchValue::OpenPorts(vec![22, 80])),
            ],
        )];
        let rows = format_rows(&results, false);
        assert_eq!(
            rows,
            vec![vec![
                "10.0.0.1".to_string(),
                "vivo".to_string(),
                "12".to_string(),
                "host.local".to_string(),
                "22,80".to_string(),
                "-".to_string(),
                "-".to_string(),
                "-".to_string(),
            ]]
        );
    }

    #[test]
    fn host_morto_escluso_di_default() {
        let results = vec![result([10, 0, 0, 2], vec![("ping", FetchValue::Dead)])];
        assert!(format_rows(&results, false).is_empty());
    }

    #[test]
    fn host_morto_incluso_con_show_dead() {
        let results = vec![result([10, 0, 0, 2], vec![("ping", FetchValue::Dead)])];
        let rows = format_rows(&results, true);
        assert_eq!(
            rows,
            vec![vec![
                "10.0.0.2".to_string(),
                "morto".to_string(),
                "-".to_string(),
                "-".to_string(),
                "-".to_string(),
                "-".to_string(),
                "-".to_string(),
                "-".to_string(),
            ]]
        );
    }

    #[test]
    fn nessuna_porta_aperta_mostra_trattino() {
        let results = vec![result(
            [10, 0, 0, 3],
            vec![
                ("ping", FetchValue::Alive { rtt_ms: 1 }),
                ("hostname", FetchValue::Hostname(None)),
                ("ports", FetchValue::OpenPorts(vec![])),
            ],
        )];
        let rows = format_rows(&results, false);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][3], "-", "hostname assente");
        assert_eq!(rows[0][4], "-", "nessuna porta aperta");
        assert_eq!(rows[0][5], "-", "mac assente");
        assert_eq!(rows[0][6], "-", "vendor assente");
        assert_eq!(rows[0][7], "-", "banner assente");
    }

    #[test]
    fn format_rows_aggiunge_mac_vendor_e_banner() {
        let results = vec![result(
            [10, 0, 0, 1],
            vec![
                ("ping", FetchValue::Alive { rtt_ms: 1 }),
                ("mac", FetchValue::Text("aa:bb:cc:dd:ee:ff".to_string())),
                ("vendor", FetchValue::Text("Apple".to_string())),
                ("banner", FetchValue::Text("80: nginx".to_string())),
            ],
        )];
        let rows = format_rows(&results, false);
        assert_eq!(rows[0].len(), 8);
        assert_eq!(rows[0][5], "aa:bb:cc:dd:ee:ff");
        assert_eq!(rows[0][6], "Apple");
        assert_eq!(rows[0][7], "80: nginx");
    }

    /// La colonna Vendor traduce i valori neutri noti solo per la
    /// visualizzazione (T7.2); la colonna MAC mantiene il valore neutro.
    /// La lingua italiana vale solo dentro `with_language` (T7.2-bis),
    /// senza toccare lo stato globale condiviso.
    #[test]
    fn vendor_tradotto_solo_nella_colonna_vendor() {
        i18n::with_language("it", || {
            let results = vec![result(
                [10, 0, 0, 1],
                vec![
                    ("ping", FetchValue::Alive { rtt_ms: 1 }),
                    ("mac", FetchValue::Text(i18n::VALUE_PRIVATE_MAC.to_string())),
                    (
                        "vendor",
                        FetchValue::Text(i18n::VALUE_PRIVATE_MAC.to_string()),
                    ),
                ],
            )];
            let rows = format_rows(&results, true);
            // Vendor tradotto per il display, MAC invariato.
            assert_eq!(rows[0][6], "(MAC privato/casuale)");
            assert_eq!(rows[0][5], "(private/random MAC)");
        });
    }

    #[test]
    fn banner_lungo_troncato_a_quaranta_caratteri_con_puntini() {
        let long = "x".repeat(50);
        let results = vec![result(
            [10, 0, 0, 1],
            vec![
                ("ping", FetchValue::Alive { rtt_ms: 1 }),
                ("banner", FetchValue::Text(long)),
            ],
        )];
        let rows = format_rows(&results, false);
        assert_eq!(rows[0][7], format!("{}...", "x".repeat(BANNER_MAX)));
        assert_eq!(rows[0][7].chars().count(), BANNER_MAX + 3);
    }

    /// Intestazioni della tabella come stringhe possedute.
    fn headers_owned() -> Vec<String> {
        HEADERS.iter().map(|&header| header.to_string()).collect()
    }

    #[test]
    fn drop_colonne_opzionali_tutte_vuote_torna_a_cinque() {
        let rows = vec![vec![EMPTY.to_string(); 8], vec![EMPTY.to_string(); 8]];
        let (headers, rows) = drop_empty_optional_columns(headers_owned(), rows);
        assert_eq!(headers.len(), 5);
        assert_eq!(headers[4], "Porte aperte");
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.len() == 5));
    }

    #[test]
    fn drop_colonne_opzionali_solo_banner_piena() {
        let mut row = vec![EMPTY.to_string(); 8];
        row[7] = "80: nginx".to_string();
        let (headers, rows) = drop_empty_optional_columns(headers_owned(), vec![row]);
        assert_eq!(
            headers,
            vec![
                "IP".to_string(),
                "Stato".to_string(),
                "RTT (ms)".to_string(),
                "Hostname".to_string(),
                "Porte aperte".to_string(),
                "Banner".to_string(),
            ]
        );
        assert_eq!(rows[0].len(), 6);
        assert_eq!(rows[0][5], "80: nginx");
    }

    #[test]
    fn drop_colonne_opzionali_nessuna_riga_torna_a_cinque() {
        let (headers, rows) = drop_empty_optional_columns(headers_owned(), vec![]);
        assert_eq!(headers.len(), 5);
        assert!(rows.is_empty());
    }

    #[test]
    fn drop_colonne_opzionali_mantiene_colonna_con_dati() {
        let mut row = vec![EMPTY.to_string(); 8];
        row[5] = "aa:bb:cc:dd:ee:ff".to_string();
        let (headers, rows) = drop_empty_optional_columns(headers_owned(), vec![row]);
        assert_eq!(headers.len(), 6);
        assert_eq!(headers[5], "MAC");
        assert_eq!(rows[0][5], "aa:bb:cc:dd:ee:ff");
    }

    #[test]
    fn print_table_e_summary_non_vanno_in_panic() {
        let results = vec![
            result(
                [10, 0, 0, 1],
                vec![("ping", FetchValue::Alive { rtt_ms: 5 })],
            ),
            result([10, 0, 0, 2], vec![("ping", FetchValue::Dead)]),
        ];
        print_table(&results, true);
        print_summary(&results, Duration::from_millis(1500));
    }

    /// is_broken_pipe riconosce solo il kind BrokenPipe.
    #[test]
    fn is_broken_pipe_riconosce_solo_broken_pipe() {
        let broken = std::io::Error::from(std::io::ErrorKind::BrokenPipe);
        assert!(is_broken_pipe(&broken));
        let other = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert!(!is_broken_pipe(&other));
        let interrupted = std::io::Error::from(std::io::ErrorKind::Interrupted);
        assert!(!is_broken_pipe(&interrupted));
    }

    #[test]
    fn detect_format_da_estensione_csv() {
        let format = detect_format(Path::new("risultati.csv"), None).expect("estensione nota");
        assert_eq!(format, ExportFormat::Csv);
    }

    #[test]
    fn detect_format_estensione_maiuscola_json() {
        let format =
            detect_format(Path::new("risultati.JSON"), None).expect("estensione case-insensitive");
        assert_eq!(format, ExportFormat::Json);
    }

    #[test]
    fn detect_format_estensione_sconosciuta_senza_format_errore() {
        let err = detect_format(Path::new("risultati.xyz"), None).expect_err("deve fallire");
        assert!(err.to_string().contains("--format"), "messaggio: {err}");
    }

    #[test]
    fn detect_format_estensione_sconosciuta_con_format_csv() {
        let format =
            detect_format(Path::new("risultati.xyz"), Some(OutFormat::Csv)).expect("format dato");
        assert_eq!(format, ExportFormat::Csv);
    }

    #[test]
    fn save_results_scrive_il_file_in_csv() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("out.csv");
        let results = vec![result(
            [10, 0, 0, 1],
            vec![
                ("ping", FetchValue::Alive { rtt_ms: 5 }),
                ("ports", FetchValue::OpenPorts(vec![22, 80])),
            ],
        )];
        save_results(&results, ExportFormat::Csv, &path).expect("scrittura riuscita");
        let content = std::fs::read_to_string(&path).expect("file leggibile");
        assert!(
            content.starts_with("ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner\n"),
            "intestazione: {content}"
        );
        assert!(
            content.contains("10.0.0.1,true,5,,22;80,,,"),
            "riga: {content}"
        );
    }

    #[test]
    fn save_results_su_percorso_non_valido_errore() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Una directory al posto del file: la creazione fallisce.
        let err = save_results(&[], ExportFormat::Csv, dir.path()).expect_err("deve fallire");
        assert!(
            err.to_string().contains("impossibile creare"),
            "messaggio: {err}"
        );
    }

    #[test]
    fn error_count_con_zero_uno_e_tre_host() {
        // Nessun host: nessun errore.
        assert_eq!(error_count(&[]), 0);
        // Un host con ping in errore: un errore.
        let uno = vec![result(
            [10, 0, 0, 1],
            vec![("ping", FetchValue::Error("boom".to_string()))],
        )];
        assert_eq!(error_count(&uno), 1);
        // Tre host: uno vivo, uno con ping in errore, uno morto ma con un
        // altro valore in errore (basta un solo valore in errore per contare).
        let tre = vec![
            result(
                [10, 0, 0, 1],
                vec![("ping", FetchValue::Alive { rtt_ms: 1 })],
            ),
            result(
                [10, 0, 0, 2],
                vec![("ping", FetchValue::Error("boom".to_string()))],
            ),
            result(
                [10, 0, 0, 3],
                vec![
                    ("ping", FetchValue::Dead),
                    ("vendor", FetchValue::Error("boom".to_string())),
                ],
            ),
        ];
        assert_eq!(error_count(&tre), 2);
    }

    #[test]
    fn host_con_ping_error_mostra_stato_errore() {
        let results = vec![result(
            [10, 0, 0, 1],
            vec![("ping", FetchValue::Error("boom".to_string()))],
        )];
        // Nascosto di default, come i morti.
        assert!(format_rows(&results, false).is_empty());
        // Visibile con show_dead, stato "errore".
        let rows = format_rows(&results, true);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][1], "errore");
    }

    #[test]
    fn error_summary_line_assente_senza_errori() {
        let results = vec![result(
            [10, 0, 0, 1],
            vec![("ping", FetchValue::Alive { rtt_ms: 1 })],
        )];
        assert!(error_summary_line(&results).is_none());
    }

    #[test]
    fn error_summary_line_presente_con_errori() {
        let results = vec![result(
            [10, 0, 0, 1],
            vec![("ping", FetchValue::Error("boom".to_string()))],
        )];
        let line = error_summary_line(&results).expect("riepilogo atteso");
        assert!(line.contains("1 host non verificati"), "riga: {line}");
        assert!(line.contains("ulimit -n"), "riga: {line}");
    }

    #[test]
    fn concurrency_warning_nessuno_se_effective_non_minore() {
        // Nessun messaggio se effective == threads (e nemmeno se maggiore).
        assert!(concurrency_warning(200, 200, 10240).is_none());
        assert!(concurrency_warning(200, 300, 10240).is_none());
    }

    #[test]
    fn concurrency_warning_messaggio_se_effective_minore() {
        let msg = concurrency_warning(200, 27, 256).expect("avviso atteso");
        assert_eq!(
            msg,
            "Concorrenza ridotta da 200 a 27 per il limite di file aperti (256): usa ulimit -n."
        );
    }
}
