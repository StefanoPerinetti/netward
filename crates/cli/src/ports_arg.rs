use anyhow::bail;

/// Interpreta una stringa di porte (es. "22,80,8000-8010").
/// Formati accettati: porta singola ("80"), elenco ("22,80,443"),
/// intervallo ("1-1024") e misti ("22,80,8000-8010").
/// Restituisce le porte in ordine crescente, senza duplicati.
/// Restituisce un errore per: porta 0, porta > 65535, intervallo
/// invertito, testo non numerico, stringa vuota.
pub fn parse_ports(s: &str) -> anyhow::Result<Vec<u16>> {
    if s.trim().is_empty() {
        bail!("stringa porte vuota");
    }
    let mut ports: Vec<u16> = Vec::new();
    for token in s.split(',') {
        let token = token.trim();
        if let Some((start, end)) = token.split_once('-') {
            let (start, end) = (parse_port(start)?, parse_port(end)?);
            if start > end {
                bail!("intervallo invertito: {start}-{end}");
            }
            ports.extend(start..=end);
        } else {
            ports.push(parse_port(token)?);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

/// Parsa una singola porta o un estremo di intervallo: deve essere un
/// intero positivo tra 1 e 65535, senza caratteri non numerici.
fn parse_port(token: &str) -> anyhow::Result<u16> {
    let token = token.trim();
    if token.is_empty() || !token.chars().all(|c| c.is_ascii_digit()) {
        bail!("testo non numerico: {token:?}");
    }
    let value: u32 = token
        .parse()
        .map_err(|_| anyhow::anyhow!("porta troppo grande: {token}"))?;
    if value == 0 {
        bail!("la porta 0 non è valida");
    }
    if value > u16::MAX as u32 {
        bail!("porta {value} fuori intervallo (max 65535)");
    }
    Ok(value as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::TestCaseError;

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
        let err = parse_ports("0").expect_err("deve fallire");
        assert!(err.to_string().contains("0"), "messaggio: {err}");
    }

    #[test]
    fn porta_oltre_65535_non_valida() {
        assert!(parse_ports("65536").is_err());
        assert!(parse_ports("1-70000").is_err());
    }

    #[test]
    fn intervallo_invertito_non_valido() {
        assert!(parse_ports("100-50").is_err());
    }

    #[test]
    fn testo_non_numerico_non_valido() {
        for input in ["abc", "80,abc", "1-2-3", "80,,443", "  "] {
            assert!(parse_ports(input).is_err(), "atteso errore per {input:?}");
        }
    }

    #[test]
    fn stringa_vuota_non_valida() {
        assert!(parse_ports("").is_err());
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
