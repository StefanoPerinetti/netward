/// Interpreta una stringa di porte (es. "22,80,8000-8010").
/// Formati accettati: porta singola ("80"), elenco ("22,80,443"),
/// intervallo ("1-1024") e misti ("22,80,8000-8010").
/// Restituisce le porte in ordine crescente, senza duplicati.
/// Wrapper sottile su `netward_core::ports_spec::parse_ports`: la logica di
/// parsing vive nel core, qui l'errore viene tradotto nella lingua in uso
/// (T7.3, `i18n::describe_port_error`) e convertito in `anyhow::Error`.
pub fn parse_ports(s: &str) -> anyhow::Result<Vec<u16>> {
    netward_core::ports_spec::parse_ports(s)
        .map_err(|e| anyhow::anyhow!(netward_core::i18n::describe_port_error(&e)))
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
        // L'errore del core e tradotto nella lingua in uso (T7.3);
        // la lingua predefinita e l'inglese.
        assert!(err.to_string().contains("not a number"), "messaggio: {err}");
    }
}
