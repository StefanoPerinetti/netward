/// Interpreta una stringa di porte (es. "22,80,8000-8010").
/// Formati accettati: porta singola ("80"), elenco ("22,80,443"),
/// intervallo ("1-1024") e misti ("22,80,8000-8010").
/// Restituisce le porte in ordine crescente, senza duplicati.
/// Wrapper sottile su `rustscan_core::ports_spec::parse_ports`: la logica di
/// parsing vive nel core, qui si converte solo l'errore in `anyhow::Error`.
pub fn parse_ports(s: &str) -> anyhow::Result<Vec<u16>> {
    rustscan_core::ports_spec::parse_ports(s).map_err(anyhow::Error::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    // La logica del parser e testata nel core (crates/core/src/ports_spec.rs);
    // qui restano solo i test del wrapper anyhow.

    #[test]
    fn wrapper_porte_valide() {
        let expected: Vec<u16> = std::iter::once(22)
            .chain(std::iter::once(80))
            .chain(8000..=8010)
            .collect();
        assert_eq!(parse_ports("22,80,8000-8010").expect("valide"), expected);
    }

    #[test]
    fn wrapper_porte_non_valide() {
        let err = parse_ports("abc").expect_err("deve fallire");
        // L'errore del core arriva integro nel wrapper anyhow.
        assert!(err.to_string().contains("non numerico"), "messaggio: {err}");
    }
}
