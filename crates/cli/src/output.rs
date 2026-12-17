use rustscan_core::result::HostResult;

/// Righe della tabella (IP, Stato, RTT, Hostname, Porte).
pub fn format_rows(_results: &[HostResult], _show_dead: bool) -> Vec<Vec<String>> {
    todo!();
}

/// Stampa la tabella su stdout.
pub fn print_table(_results: &[HostResult], _show_dead: bool) {
    todo!();
}
