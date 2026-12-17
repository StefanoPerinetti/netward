use crate::{
    result::{FetchValue, HostResult},
    CoreError, Result,
};
use std::io::Write;

/// Formati di export supportati.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    /// CSV con intestazione `ip,alive,rtt_ms,hostname,open_ports`.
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
/// separate da punto e virgola. Gli host morti hanno campi vuoti.
fn export_csv(results: &[HostResult], out: &mut dyn Write) -> Result<()> {
    let mut writer = csv::Writer::from_writer(out);
    writer
        .write_record(["ip", "alive", "rtt_ms", "hostname", "open_ports"])
        .map_err(csv_error)?;
    for result in results {
        writer.write_record(csv_row(result)).map_err(csv_error)?;
    }
    writer.flush()?;
    Ok(())
}

/// Costruisce la riga CSV di un host: `ip,alive,rtt_ms,hostname,open_ports`.
fn csv_row(result: &HostResult) -> [String; 5] {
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
    [
        result.ip.to_string(),
        result.is_alive().to_string(),
        rtt_ms,
        hostname,
        open_ports,
    ]
}

/// JSON: array di `HostResult` scritto in modo leggibile (pretty).
fn export_json(results: &[HostResult], out: &mut dyn Write) -> Result<()> {
    serde_json::to_writer_pretty(out, results).map_err(|e| CoreError::Serialize(e.to_string()))
}

/// TXT: una riga per host, campi separati da doppi spazi, ad esempio
/// `192.168.1.5  alive  3ms  host.local  22,80`. Gli host morti
/// producono `ip  dead`.
fn export_txt(results: &[HostResult], out: &mut dyn Write) -> Result<()> {
    for result in results {
        writeln!(out, "{}", txt_line(result))?;
    }
    Ok(())
}

/// Costruisce la riga TXT di un host.
fn txt_line(result: &HostResult) -> String {
    if !result.is_alive() {
        return format!("{}  dead", result.ip);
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

    fn export_to_string(results: &[HostResult], format: ExportFormat) -> String {
        let mut buffer = Vec::new();
        export(results, format, &mut buffer).expect("export non deve fallire");
        String::from_utf8(buffer).expect("output valido in UTF-8")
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
        assert_eq!(csv, "ip,alive,rtt_ms,hostname,open_ports\n");
    }

    #[test]
    fn csv_un_host_produce_una_riga() {
        let results = vec![host([192, 168, 1, 5], 3, Some("host.local"), vec![22, 80])];
        let csv = export_to_string(&results, ExportFormat::Csv);
        assert_eq!(
            csv,
            "ip,alive,rtt_ms,hostname,open_ports\n192.168.1.5,true,3,host.local,22;80\n"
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
        assert_eq!(lines[0], "ip,alive,rtt_ms,hostname,open_ports");
        assert_eq!(lines[1], "10.0.0.1,true,1,a.local,22");
        assert_eq!(lines[2], "10.0.0.2,true,2,,80;443");
        assert_eq!(lines[3], "10.0.0.3,false,,,");
    }

    #[test]
    fn csv_host_morto_ha_campi_vuoti() {
        let results = vec![dead_host([192, 168, 1, 9])];
        let csv = export_to_string(&results, ExportFormat::Csv);
        assert_eq!(
            csv,
            "ip,alive,rtt_ms,hostname,open_ports\n192.168.1.9,false,,,\n"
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
}
