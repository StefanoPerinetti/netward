//! Parsing delle porte per la scansione: porte singole, elenchi, intervalli
//! e forme miste (es. "22,80,8000-8010"). Logica unica usata da CLI e GUI.

/// Errori del parsing delle porte (`parse_ports`). Ogni messaggio occupa una
/// sola riga, per essere mostrato direttamente nella barra di stato della
/// GUI. I testi sono in inglese (T7.3): CLI e GUI li traducono a video con
/// `i18n::describe_port_error`.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PortParseError {
    /// Stringa vuota o fatta solo di spazi.
    #[error("port string is empty")]
    Empty,
    /// Porta 0 o maggiore di 65535; il payload e il testo della porta non valida.
    #[error("invalid port {0}: must be between 1 and 65535")]
    OutOfRange(String),
    /// Intervallo con inizio maggiore della fine.
    #[error("reversed range: {0}-{1}")]
    ReversedRange(u16, u16),
    /// Voce non composta solo da cifre; il payload e il testo non numerico.
    #[error("not a number: {0:?}")]
    NotNumeric(String),
}

/// Interpreta una stringa di porte (es. "22,80,8000-8010").
///
/// Formati accettati: porta singola ("80"), elenco ("22,80,443"), intervallo
/// ("1-1024") e misti ("22,80,8000-8010"). Spazi attorno a numeri, virgole e
/// trattini sono tollerati. Restituisce le porte in ordine crescente, senza
/// duplicati; nessun limite sul numero di porte.
///
/// # Errori
///
/// Restituisce [`PortParseError`] per: stringa vuota o fatta solo di spazi,
/// porta 0 o fuori intervallo (> 65535), intervallo invertito, testo non
/// numerico.
pub fn parse_ports(s: &str) -> Result<Vec<u16>, PortParseError> {
    if s.trim().is_empty() {
        return Err(PortParseError::Empty);
    }
    let mut ports: Vec<u16> = Vec::new();
    for token in s.split(',') {
        let token = token.trim();
        if let Some((start, end)) = token.split_once('-') {
            let start = parse_single_port(start)?;
            let end = parse_single_port(end)?;
            if start > end {
                return Err(PortParseError::ReversedRange(start, end));
            }
            ports.extend(start..=end);
        } else {
            ports.push(parse_single_port(token)?);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

/// Parsa una singola porta o un estremo di intervallo: deve essere un intero
/// positivo tra 1 e 65535, senza caratteri non numerici. Gli spazi attorno al
/// testo sono tollerati.
fn parse_single_port(token: &str) -> Result<u16, PortParseError> {
    let token = token.trim();
    if token.is_empty() || !token.chars().all(|c| c.is_ascii_digit()) {
        return Err(PortParseError::NotNumeric(token.to_string()));
    }
    // Parse in u64: se la stringa e piu lunga il parse fallisce e il fallback
    // u64::MAX mantiene l'esito corretto (fuori intervallo), senza overflow.
    let value: u64 = token.parse().unwrap_or(u64::MAX);
    if value == 0 || value > u16::MAX as u64 {
        return Err(PortParseError::OutOfRange(token.to_string()));
    }
    Ok(value as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::TestCaseError;

    // ---- Casi spostati dalla CLI (crates/cli/src/ports_arg.rs) ----

    #[test]
    fn porta_singola_ok() {
        assert_eq!(parse_ports("80").expect("valida"), vec![80]);
    }

    #[test]
    fn elenco_di_porte() {
        assert_eq!(parse_ports("22,80,443").expect("valida"), vec![22, 80, 443]);
    }

    #[test]
    fn intervallo_semplice() {
        let result = parse_ports("1-1024").expect("valida");
        assert_eq!(result.len(), 1024);
        assert_eq!(result.first(), Some(&1));
        assert_eq!(result.last(), Some(&1024));
    }

    #[test]
    fn misti_elenco_e_intervallo() {
        let expected: Vec<u16> = std::iter::once(22)
            .chain(std::iter::once(80))
            .chain(8000..=8010)
            .collect();
        assert_eq!(parse_ports("22,80,8000-8010").expect("valida"), expected);
    }

    #[test]
    fn ordinamento_crescente_e_dedup() {
        assert_eq!(
            parse_ports("80,22,80,1-2").expect("valida"),
            vec![1, 2, 22, 80]
        );
    }

    #[test]
    fn porta_zero_non_valida() {
        assert_eq!(
            parse_ports("0"),
            Err(PortParseError::OutOfRange("0".to_string()))
        );
    }

    #[test]
    fn porta_oltre_65535_non_valida() {
        assert_eq!(
            parse_ports("65536"),
            Err(PortParseError::OutOfRange("65536".to_string()))
        );
        assert_eq!(
            parse_ports("1-70000"),
            Err(PortParseError::OutOfRange("70000".to_string()))
        );
    }

    #[test]
    fn intervallo_invertito_non_valido() {
        assert_eq!(
            parse_ports("100-50"),
            Err(PortParseError::ReversedRange(100, 50))
        );
    }

    #[test]
    fn testo_non_numerico_non_valido() {
        for input in ["abc", "80,abc", "1-2-3", "80,,443"] {
            assert!(parse_ports(input).is_err(), "atteso errore per {input:?}");
        }
    }

    #[test]
    fn stringa_vuota_non_valida() {
        assert_eq!(parse_ports(""), Err(PortParseError::Empty));
        // Solo spazi: stessa categoria "vuoto".
        assert_eq!(parse_ports("  "), Err(PortParseError::Empty));
    }

    // ---- Casi spostati dalla GUI (crates/gui/src/state.rs) ----

    #[test]
    fn spazi_attorno_a_virgole_e_numere() {
        // Dalla GUI: "22, 80, 8000-8002" era valido.
        assert_eq!(
            parse_ports("22, 80, 8000-8002").expect("valida"),
            vec![22, 80, 8000, 8001, 8002]
        );
        // Nuovo: spazi attorno a numeri e virgole.
        assert_eq!(parse_ports(" 22 , 80 ").expect("valida"), vec![22, 80]);
    }

    #[test]
    fn voce_vuota_tra_virgole_non_valida() {
        // Dalla GUI: "22," era non valido.
        assert!(parse_ports("22,").is_err());
        // Nuovo: "22,,80".
        assert!(parse_ports("22,,80").is_err());
    }

    #[test]
    fn porte_duplicate_vengono_deduplicate() {
        // Dalla GUI: "22,22" e "8000-8010,8001" erano errori; con il parser
        // del core sono validi perche le porte duplicate vengono deduplicate.
        assert_eq!(parse_ports("22,22").expect("valida"), vec![22]);
        assert_eq!(
            parse_ports("8000-8010,8001").expect("valida"),
            (8000..=8010).collect::<Vec<u16>>()
        );
        // Nuovo: "80,80".
        assert_eq!(parse_ports("80,80").expect("valida"), vec![80]);
    }

    #[test]
    fn intervallo_invertito_80_22() {
        // Dalla GUI: "80-22".
        assert_eq!(
            parse_ports("80-22"),
            Err(PortParseError::ReversedRange(80, 22))
        );
        // Nuovo: "90-80".
        assert_eq!(
            parse_ports("90-80"),
            Err(PortParseError::ReversedRange(90, 80))
        );
    }

    // ---- Casi nuovi richiesti dal task ----

    #[test]
    fn intervallo_massimo() {
        // Nuovo: "1-65535".
        let result = parse_ports("1-65535").expect("valida");
        assert_eq!(result.len(), 65535);
        assert_eq!(result.first(), Some(&1));
        assert_eq!(result.last(), Some(&65535));
    }

    #[test]
    fn trattini_senza_numere_non_validi() {
        // Nuovi: "80-" e "-80".
        assert!(parse_ports("80-").is_err());
        assert!(parse_ports("-80").is_err());
    }

    #[test]
    fn separatore_sconosciuto_non_valido() {
        // Nuovo: "22;80" (il separatore e la virgola, non il punto e virgola).
        assert!(parse_ports("22;80").is_err());
    }

    proptest! {
        /// Per ogni intervallo "a-b" con a <= b: esattamente b-a+1 porte,
        /// in ordine crescente, senza duplicati, dagli estremi attesi.
        #[test]
        fn proptest_intervallo_valido(a in 1u16..=u16::MAX, b in 1u16..=u16::MAX) {
            prop_assume!(a <= b);
            let input = format!("{a}-{b}");
            let result = match parse_ports(&input) {
                Ok(v) => v,
                Err(e) => return Err(TestCaseError::fail(e.to_string())),
            };
            prop_assert_eq!(result.len(), usize::from(b) - usize::from(a) + 1);
            prop_assert!(result.windows(2).all(|w| w[0] < w[1]));
            prop_assert_eq!(result.first(), Some(&a));
            prop_assert_eq!(result.last(), Some(&b));
        }
    }
}
