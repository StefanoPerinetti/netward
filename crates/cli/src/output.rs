use crate::args::OutFormat;
use comfy_table::Table;
use rustscan_core::{
    export::{export, ExportFormat},
    result::{FetchValue, HostResult},
};
use std::path::Path;
use std::time::Duration;

/// Intestazioni delle colonne della tabella dei risultati.
const HEADERS: [&str; 5] = ["IP", "Stato", "RTT (ms)", "Hostname", "Porte aperte"];

/// Valore mostrato nelle celle quando il dato non e disponibile.
const EMPTY: &str = "-";

/// Costruisce le righe della tabella (IP, Stato, RTT, Hostname, Porte).
/// Di default include solo gli host vivi; con `show_dead` anche i morti.
pub fn format_rows(results: &[HostResult], show_dead: bool) -> Vec<Vec<String>> {
    results
        .iter()
        .filter(|result| show_dead || result.is_alive())
        .map(row_for)
        .collect()
}

/// Una riga per host: IP, Stato, RTT (ms), Hostname, Porte aperte.
fn row_for(result: &HostResult) -> Vec<String> {
    let stato = if result.is_alive() { "vivo" } else { "morto" };
    vec![
        result.ip.to_string(),
        stato.to_string(),
        rtt_cell(result),
        hostname_cell(result),
        ports_cell(result),
    ]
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

/// Stampa la tabella dei risultati su stdout.
pub fn print_table(results: &[HostResult], show_dead: bool) {
    let mut table = Table::new();
    table.set_header(HEADERS);
    for row in format_rows(results, show_dead) {
        table.add_row(row);
    }
    println!("{table}");
}

/// Stampa su stderr il riepilogo finale: "N host vivi su M scansionati in X.Xs".
pub fn print_summary(results: &[HostResult], elapsed: Duration) {
    let alive = results.iter().filter(|result| result.is_alive()).count();
    let total = results.len();
    eprintln!(
        "{alive} host vivi su {total} scansionati in {:.1}s",
        elapsed.as_secs_f64()
    );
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
/// tramite rustscan_core::export::export; al termine stampa su stderr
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
            content.starts_with("ip,alive,rtt_ms,hostname,open_ports\n"),
            "intestazione: {content}"
        );
        assert!(
            content.contains("10.0.0.1,true,5,,22;80"),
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
}
