use crate::{
    result::{FetchValue, HostResult},
    CoreError, Result,
};
use std::io::Write;

/// Formati di export supportati.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    /// CSV con intestazione `ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner`.
    Csv,
    /// JSON: array di `HostResult` formattato con indentazione.
    Json,
    /// TXT: una riga per host.
    Txt,
}

/// Scrive i risultati nel formato richiesto.
pub fn export(results: &[HostResult], format: ExportFormat, out: &mut dyn Write) -> Result<()> {
    match format {
        ExportFormat::Csv => export_csv(results, out),
        ExportFormat::Json => export_json(results, out),
        ExportFormat::Txt => export_txt(results, out),
    }
}

/// CSV: intestazione fissa e una riga per host; le porte aperte sono
/// separate da punto e virgola. Gli host morti hanno campi vuoti; la
/// colonna "alive" vale "true", "false" oppure "error" (ping in errore).
fn export_csv(results: &[HostResult], out: &mut dyn Write) -> Result<()> {
    let mut writer = csv::Writer::from_writer(out);
    writer
        .write_record([
            "ip",
            "alive",
            "rtt_ms",
            "hostname",
            "open_ports",
            "mac",
            "vendor",
            "banner",
        ])
        .map_err(csv_error)?;
    for result in results {
        writer.write_record(csv_row(result)).map_err(csv_error)?;
    }
    writer.flush()?;
    Ok(())
}

/// Costruisce la riga CSV di un host: `ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner`.
/// La colonna "alive" vale "true" (ping Alive), "error" (ping in errore)
/// oppure "false" (negli altri casi). I campi mac, vendor e banner usano il
/// contenuto di `FetchValue::Text`; `NotAvailable`, `Error` e valori assenti
/// producono campi vuoti.
fn csv_row(result: &HostResult) -> [String; 8] {
    let rtt_ms = match result.values.get("ping") {
        Some(FetchValue::Alive { rtt_ms }) => rtt_ms.to_string(),
        _ => String::new(),
    };
    let hostname = match result.values.get("hostname") {
        Some(FetchValue::Hostname(Some(name))) => name.clone(),
        _ => String::new(),
    };
    let open_ports = match result.values.get("ports") {
        Some(FetchValue::OpenPorts(ports)) => join_ports(ports, ';'),
        _ => String::new(),
    };
    let mac = match result.values.get("mac") {
        Some(FetchValue::Text(text)) => text.clone(),
        _ => String::new(),
    };
    let vendor = match result.values.get("vendor") {
        Some(FetchValue::Text(text)) => text.clone(),
        _ => String::new(),
    };
    let banner = match result.values.get("banner") {
        Some(FetchValue::Text(text)) => text.clone(),
        _ => String::new(),
    };
    [
        result.ip.to_string(),
        alive_cell(result).to_string(),
        rtt_ms,
        hostname,
        open_ports,
        mac,
        vendor,
        banner,
    ]
}

/// JSON: array di `HostResult` scritto in modo leggibile (pretty).
fn export_json(results: &[HostResult], out: &mut dyn Write) -> Result<()> {
    serde_json::to_writer_pretty(out, results).map_err(|e| CoreError::Serialize(e.to_string()))
}

/// TXT: una riga per host, campi separati da doppi spazi, ad esempio
/// `192.168.1.5  alive  3ms  host.local  22,80  aa:bb:cc:dd:ee:ff  Vendor`.
/// In coda alla riga vengono aggiunti MAC e vendor quando disponibili.
/// Gli host morti producono `ip  dead`, quelli con ping in errore `ip  errore`.
fn export_txt(results: &[HostResult], out: &mut dyn Write) -> Result<()> {
    for result in results {
        writeln!(out, "{}", txt_line(result))?;
    }
    Ok(())
}

/// Costruisce la riga TXT di un host.
fn txt_line(result: &HostResult) -> String {
    if !result.is_alive() {
        let status = if ping_error(result) { "errore" } else { "dead" };
        return format!("{}  {status}", result.ip);
    }
    let mut parts = vec![result.ip.to_string(), "alive".to_string()];
    if let Some(FetchValue::Alive { rtt_ms }) = result.values.get("ping") {
        parts.push(format!("{rtt_ms}ms"));
    }
    if let Some(FetchValue::Hostname(Some(name))) = result.values.get("hostname") {
        parts.push(name.clone());
    }
    if let Some(FetchValue::OpenPorts(ports)) = result.values.get("ports") {
        if !ports.is_empty() {
            parts.push(join_ports(ports, ','));
        }
    }
    if let Some(FetchValue::Text(mac)) = result.values.get("mac") {
        parts.push(mac.clone());
    }
    if let Some(FetchValue::Text(vendor)) = result.values.get("vendor") {
        parts.push(vendor.clone());
    }
    parts.join("  ")
}

/// Unisce le porte con il separatore indicato.
fn join_ports(ports: &[u16], separator: char) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(&separator.to_string())
}

/// True se il fetcher "ping" ha riportato un errore.
fn ping_error(result: &HostResult) -> bool {
    matches!(result.values.get("ping"), Some(FetchValue::Error(_)))
}

/// Valore della colonna "alive" nel CSV: "true" se il ping ha riportato
/// Alive, "error" se il ping ha riportato un errore, "false" negli altri
/// casi (ping Dead o assente).
fn alive_cell(result: &HostResult) -> &'static str {
    match result.values.get("ping") {
        Some(FetchValue::Error(_)) => "error",
        Some(FetchValue::Alive { .. }) => "true",
        _ => "false",
    }
}

/// Converte gli errori del crate csv in `CoreError::Serialize`.
fn csv_error(error: csv::Error) -> CoreError {
    CoreError::Serialize(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeMap, net::IpAddr};

    fn host(ip: [u8; 4], rtt_ms: u32, hostname: Option<&str>, ports: Vec<u16>) -> HostResult {
        let mut values = BTreeMap::new();
        values.insert("ping".to_string(), FetchValue::Alive { rtt_ms });
        values.insert(
            "hostname".to_string(),
            FetchValue::Hostname(hostname.map(str::to_string)),
        );
        values.insert("ports".to_string(), FetchValue::OpenPorts(ports));
        HostResult {
            ip: IpAddr::from(ip),
            values,
        }
    }

    fn dead_host(ip: [u8; 4]) -> HostResult {
        let mut values = BTreeMap::new();
        values.insert("ping".to_string(), FetchValue::Dead);
        HostResult {
            ip: IpAddr::from(ip),
            values,
        }
    }

    /// Host vivo con hostname assente, una porta aperta e (facoltativi)
    /// mac, vendor e banner come `FetchValue::Text`.
    fn host_con_testi(
        ip: [u8; 4],
        rtt_ms: u32,
        mac: Option<&str>,
        vendor: Option<&str>,
        banner: Option<&str>,
    ) -> HostResult {
        let mut values = BTreeMap::new();
        values.insert("ping".to_string(), FetchValue::Alive { rtt_ms });
        values.insert("hostname".to_string(), FetchValue::Hostname(None));
        values.insert("ports".to_string(), FetchValue::OpenPorts(vec![80]));
        if let Some(mac) = mac {
            values.insert("mac".to_string(), FetchValue::Text(mac.to_string()));
        }
        if let Some(vendor) = vendor {
            values.insert("vendor".to_string(), FetchValue::Text(vendor.to_string()));
        }
        if let Some(banner) = banner {
            values.insert("banner".to_string(), FetchValue::Text(banner.to_string()));
        }
        HostResult {
            ip: IpAddr::from(ip),
            values,
        }
    }

    fn export_to_string(results: &[HostResult], format: ExportFormat) -> String {
        let mut buffer = Vec::new();
        export(results, format, &mut buffer).expect("export non deve fallire");
        String::from_utf8(buffer).expect("output valido in UTF-8")
    }

    /// Host con ping in errore (errore di risorse, es. `i18n::ERROR_FD_EXHAUSTED`).
    fn error_host(ip: [u8; 4]) -> HostResult {
        let mut values = BTreeMap::new();
        values.insert(
            "ping".to_string(),
            FetchValue::Error(crate::i18n::ERROR_FD_EXHAUSTED.to_string()),
        );
        HostResult {
            ip: IpAddr::from(ip),
            values,
        }
    }

    #[test]
    fn json_round_trip_mantiene_l_uguaglianza() {
        let results = vec![
            host([192, 168, 1, 5], 3, Some("host.local"), vec![22, 80]),
            host([192, 168, 1, 6], 12, None, vec![]),
            dead_host([192, 168, 1, 7]),
        ];
        let json = export_to_string(&results, ExportFormat::Json);
        let decoded: Vec<HostResult> = serde_json::from_str(&json).expect("JSON deserializzabile");
        assert_eq!(decoded, results);
    }

    #[test]
    fn csv_zero_host_contiene_solo_l_intestazione() {
        let csv = export_to_string(&[], ExportFormat::Csv);
        assert_eq!(
            csv,
            "ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner\n"
        );
    }

    #[test]
    fn csv_un_host_produce_una_riga() {
        let results = vec![host([192, 168, 1, 5], 3, Some("host.local"), vec![22, 80])];
        let csv = export_to_string(&results, ExportFormat::Csv);
        assert_eq!(
            csv,
            "ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner\n192.168.1.5,true,3,host.local,22;80,,,\n"
        );
    }

    #[test]
    fn csv_tre_host_produce_tre_righe() {
        let results = vec![
            host([10, 0, 0, 1], 1, Some("a.local"), vec![22]),
            host([10, 0, 0, 2], 2, None, vec![80, 443]),
            dead_host([10, 0, 0, 3]),
        ];
        let csv = export_to_string(&results, ExportFormat::Csv);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(
            lines[0],
            "ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner"
        );
        assert_eq!(lines[1], "10.0.0.1,true,1,a.local,22,,,");
        assert_eq!(lines[2], "10.0.0.2,true,2,,80;443,,,");
        assert_eq!(lines[3], "10.0.0.3,false,,,,,,");
    }

    #[test]
    fn csv_host_morto_ha_campi_vuoti() {
        let results = vec![dead_host([192, 168, 1, 9])];
        let csv = export_to_string(&results, ExportFormat::Csv);
        assert_eq!(
            csv,
            "ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner\n192.168.1.9,false,,,,,,\n"
        );
    }

    #[test]
    fn csv_host_con_mac_vendor_e_banner() {
        let results = vec![host_con_testi(
            [192, 168, 1, 5],
            3,
            Some("aa:bb:cc:dd:ee:ff"),
            Some("Apple, Inc."),
            Some("80: nginx/1.24 (HTTP 200)"),
        )];
        let csv = export_to_string(&results, ExportFormat::Csv);
        // Il vendor contiene una virgola: il crate csv lo protegge tra
        // virgolette.
        assert_eq!(
            csv,
            "ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner\n\
             192.168.1.5,true,3,,80,aa:bb:cc:dd:ee:ff,\"Apple, Inc.\",80: nginx/1.24 (HTTP 200)\n"
        );
    }

    #[test]
    fn csv_host_senza_mac_vendor_e_banner_campi_vuoti() {
        let results = vec![host_con_testi([192, 168, 1, 6], 4, None, None, None)];
        let csv = export_to_string(&results, ExportFormat::Csv);
        assert_eq!(
            csv,
            "ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner\n192.168.1.6,true,4,,80,,,\n"
        );
    }

    #[test]
    fn csv_not_available_e_error_sono_campi_vuoti() {
        let mut values = BTreeMap::new();
        values.insert("ping".to_string(), FetchValue::Alive { rtt_ms: 1 });
        values.insert("mac".to_string(), FetchValue::NotAvailable);
        values.insert("vendor".to_string(), FetchValue::Error("boom".to_string()));
        values.insert("banner".to_string(), FetchValue::Text("ciao".to_string()));
        let results = vec![HostResult {
            ip: IpAddr::from([10, 0, 0, 1]),
            values,
        }];
        let csv = export_to_string(&results, ExportFormat::Csv);
        assert_eq!(
            csv,
            "ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner\n10.0.0.1,true,1,,,,,ciao\n"
        );
    }

    #[test]
    fn txt_una_riga_per_host() {
        let results = vec![
            host([192, 168, 1, 5], 3, Some("host.local"), vec![22, 80]),
            dead_host([192, 168, 1, 9]),
        ];
        let txt = export_to_string(&results, ExportFormat::Txt);
        assert_eq!(
            txt,
            "192.168.1.5  alive  3ms  host.local  22,80\n192.168.1.9  dead\n"
        );
    }

    #[test]
    fn txt_aggiunge_mac_e_vendor_in_coda() {
        let results = vec![host_con_testi(
            [192, 168, 1, 5],
            3,
            Some("aa:bb:cc:dd:ee:ff"),
            Some("Apple Inc."),
            Some("80: nginx"),
        )];
        let txt = export_to_string(&results, ExportFormat::Txt);
        // Il banner non fa parte del formato TXT: in coda solo MAC e vendor.
        assert_eq!(
            txt,
            "192.168.1.5  alive  3ms  80  aa:bb:cc:dd:ee:ff  Apple Inc.\n"
        );
    }

    #[test]
    fn csv_host_con_ping_error_alive_vale_error() {
        let results = vec![error_host([192, 168, 1, 5])];
        let csv = export_to_string(&results, ExportFormat::Csv);
        assert_eq!(
            csv,
            "ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner\n192.168.1.5,error,,,,,,\n"
        );
    }

    #[test]
    fn txt_host_con_ping_error_stato_errore() {
        let results = vec![error_host([192, 168, 1, 5])];
        let txt = export_to_string(&results, ExportFormat::Txt);
        assert_eq!(txt, "192.168.1.5  errore\n");
    }

    /// I valori neutri del core (T7.2) finiscono nei file esportati cosi
    /// come sono, senza traduzione: CSV e JSON contengono il testo inglese.
    #[test]
    fn export_scrive_i_valori_neutri_non_tradotti() {
        let mut values = BTreeMap::new();
        values.insert(
            "ping".to_string(),
            FetchValue::Error(crate::i18n::ERROR_FD_EXHAUSTED.to_string()),
        );
        values.insert(
            "vendor".to_string(),
            FetchValue::Text(crate::i18n::VALUE_PRIVATE_MAC.to_string()),
        );
        let results = vec![HostResult {
            ip: IpAddr::from([192, 168, 1, 5]),
            values,
        }];
        let csv = export_to_string(&results, ExportFormat::Csv);
        assert!(csv.contains(crate::i18n::VALUE_PRIVATE_MAC), "csv: {csv}");
        let json = export_to_string(&results, ExportFormat::Json);
        assert!(
            json.contains(crate::i18n::VALUE_PRIVATE_MAC),
            "json: {json}"
        );
        assert!(
            json.contains(crate::i18n::ERROR_FD_EXHAUSTED),
            "json: {json}"
        );
    }
}
