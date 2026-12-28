use crate::{CoreError, Result, TargetProblem};
use ipnet::Ipv4Net;
use std::iter::DoubleEndedIterator;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

/// Numero massimo di indirizzi per una scansione.
pub const MAX_TARGETS: usize = 1_048_576;

/// Interpreta una stringa di target (range, CIDR, IP singoli, separati
/// da virgola, spazi o newline) e restituisce gli IP in ordine crescente,
/// senza duplicati. Righe vuote e commenti ('#') vengono ignorati.
/// Supporta solo IPv4. Per i CIDR con prefisso minore di /31 la rete e il
/// broadcast sono esclusi (per /31 e /32 tutti gli indirizzi sono host).
/// Restituisce TooManyTargets se il numero totale di indirizzi supera
/// MAX_TARGETS (il controllo avviene prima di allocare).
pub fn parse_targets(input: &str) -> Result<Vec<IpAddr>> {
    let ranges = tokenize(input)
        .iter()
        .map(|token| parse_token(token))
        .collect::<Result<Vec<_>>>()?;
    // Conteggio prima di allocare: evita vettori oversized su input malevoli.
    let total: u64 = ranges.iter().map(|(a, b)| u64::from(b - a) + 1).sum();
    if total > MAX_TARGETS as u64 {
        return Err(CoreError::TooManyTargets(total as usize));
    }
    let mut ips: Vec<IpAddr> = Vec::with_capacity(total as usize);
    for (start, end) in ranges {
        ips.extend((start..=end).map(|v| IpAddr::from(Ipv4Addr::from(v))));
    }
    ips.sort_unstable();
    ips.dedup();
    Ok(ips)
}

/// Rimuove i commenti ("#" fino a fine riga) e suddivide su virgole,
/// spazi e newline, scartando i token vuoti.
fn tokenize(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for line in input.lines() {
        let line = line.split('#').next().unwrap_or(line);
        tokens.extend(
            line.split(|c: char| c == ',' || c.is_whitespace())
                .filter(|token| !token.is_empty())
                .map(str::to_owned),
        );
    }
    tokens
}

/// Converte un singolo token nell'intervallo chiuso [start, end] di valori u32.
/// Formati accettati: IP singolo, range completo (stesso prefisso /24),
/// range abbreviato (ultimo ottetto), CIDR.
fn parse_token(token: &str) -> Result<(u32, u32)> {
    if let Some((start, end)) = token.split_once('-') {
        return parse_range(start, end);
    }
    if token.contains('/') {
        return parse_cidr(token);
    }
    let ip = Ipv4Addr::from_str(token).map_err(|_| CoreError::InvalidTarget {
        token: token.to_string(),
        problem: TargetProblem::NotIpv4,
    })?;
    let value = u32::from(ip);
    Ok((value, value))
}

/// Parsa un range "start-end": start deve essere minore o uguale a end.
/// L'estremo finale puo essere un IPv4 completo oppure solo l'ultimo
/// ottetto (forma abbreviata, es. 192.168.1.1-254). Qualsiasi problema
/// produce un unico messaggio fisso in inglese.
fn parse_range(start: &str, end: &str) -> Result<(u32, u32)> {
    let invalid = || CoreError::InvalidTarget {
        token: format!("{start}-{end}"),
        problem: TargetProblem::InvalidRange,
    };
    let start_ip = Ipv4Addr::from_str(start).map_err(|_| invalid())?;
    let end_ip = parse_range_end(start_ip, end).ok_or_else(invalid)?;
    let (start_u32, end_u32) = (u32::from(start_ip), u32::from(end_ip));
    if start_u32 > end_u32 {
        return Err(invalid());
    }
    Ok((start_u32, end_u32))
}

/// Parsa l'estremo finale di un range: IPv4 completo oppure ultimo ottetto.
/// `None` se il valore non e un ottetto valido (0-255) ne un IPv4 valido.
fn parse_range_end(start_ip: Ipv4Addr, end: &str) -> Option<Ipv4Addr> {
    if !end.chars().all(|c| c.is_ascii_digit()) {
        return Ipv4Addr::from_str(end).ok();
    }
    let octet: u16 = end.parse().ok()?;
    if octet > 255 {
        return None;
    }
    let [a, b, c, _] = start_ip.octets();
    Some(Ipv4Addr::new(a, b, c, octet as u8))
}

/// Parsa un CIDR in notazione IPv4 (es. 10.0.0.0/24) e restituisce
/// l'intervallo chiuso [primo, ultimo] degli host. Per prefissi minori
/// di /31 la rete e il broadcast sono esclusi (come `Ipv4Net::hosts()`);
/// per /31 e /32 tutti gli indirizzi sono considerati host.
fn parse_cidr(token: &str) -> Result<(u32, u32)> {
    let net = Ipv4Net::from_str(token).map_err(|_| CoreError::InvalidTarget {
        token: token.to_string(),
        problem: TargetProblem::InvalidCidr,
    })?;
    // hosts() esclude rete e broadcast solo per prefisso < 31; primo e
    // ultimo si leggono da due copie indipendenti dell'iteratore (e un
    // intervallo, quindi next/next_back sono O(1) e non iterano tutto).
    let hosts = net.hosts();
    let start = {
        let mut first = hosts;
        first.next()
    }
    .ok_or_else(|| CoreError::InvalidTarget {
        token: token.to_string(),
        problem: TargetProblem::EmptyRange,
    })?;
    let end = {
        let mut last = hosts;
        last.next_back()
    }
    .ok_or_else(|| CoreError::InvalidTarget {
        token: token.to_string(),
        problem: TargetProblem::EmptyRange,
    })?;
    Ok((u32::from(start), u32::from(end)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn ip(octets: [u8; 4]) -> IpAddr {
        IpAddr::from(Ipv4Addr::from(octets))
    }

    fn parse_ok(input: &str) -> Vec<IpAddr> {
        parse_targets(input).expect("input valido non deve fallire")
    }

    #[test]
    fn singolo_ip() {
        assert_eq!(parse_ok("10.0.0.5"), vec![ip([10, 0, 0, 5])]);
    }

    #[test]
    fn range_completo() {
        let input = "192.168.1.1-192.168.1.4";
        assert_eq!(
            parse_ok(input),
            vec![
                ip([192, 168, 1, 1]),
                ip([192, 168, 1, 2]),
                ip([192, 168, 1, 3]),
                ip([192, 168, 1, 4]),
            ]
        );
    }

    #[test]
    fn range_abbreviato() {
        assert_eq!(
            parse_ok("10.0.0.252-255"),
            vec![
                ip([10, 0, 0, 252]),
                ip([10, 0, 0, 253]),
                ip([10, 0, 0, 254]),
                ip([10, 0, 0, 255]),
            ]
        );
        assert_eq!(parse_ok("192.168.1.1-254").len(), 254);
    }

    #[test]
    fn cidr() {
        // /30: solo gli host (rete e broadcast esclusi per prefisso < 31).
        assert_eq!(parse_ok("10.0.0.0/30").len(), 2);
        assert_eq!(parse_ok("10.0.0.7/32"), vec![ip([10, 0, 0, 7])]);
        // /31: entrambi gli indirizzi sono host.
        assert_eq!(
            parse_ok("10.0.0.0/31"),
            vec![ip([10, 0, 0, 0]), ip([10, 0, 0, 1])]
        );
    }

    #[test]
    fn cidr_24_solo_host() {
        // /24: 254 host, primo = rete + 1, ultimo = broadcast - 1.
        let result = parse_ok("10.0.0.0/24");
        assert_eq!(result.len(), 254);
        assert_eq!(result.first(), Some(&ip([10, 0, 0, 1])));
        assert_eq!(result.last(), Some(&ip([10, 0, 0, 254])));
    }

    #[test]
    fn cidr_12_dentro_limite() {
        // /12: 2^20 - 2 = 1.048.574 host, entro MAX_TARGETS.
        let result = parse_ok("10.0.0.0/12");
        assert_eq!(result.len(), 1_048_574);
        assert_eq!(result.first(), Some(&ip([10, 0, 0, 1])));
        assert_eq!(result.last(), Some(&ip([10, 15, 255, 254])));
    }

    #[test]
    fn cidr_11_oltre_limite() {
        // /11: 2^21 - 2 = 2.097.150 host, oltre MAX_TARGETS.
        assert!(matches!(
            parse_targets("10.0.0.0/11"),
            Err(CoreError::TooManyTargets(_))
        ));
    }

    #[test]
    fn range_completo_invariato_dai_cidr() {
        // I range espliciti non vengono toccati dalla regola sui CIDR.
        assert_eq!(parse_ok("10.0.0.0-10.0.0.255").len(), 256);
    }

    #[test]
    fn elenco_misto_cidr_e_ip_senza_duplicati() {
        // 10.0.0.1 e gia dentro la /24: il risultato resta 254, ordinato.
        let result = parse_ok("10.0.0.0/24,10.0.0.1");
        assert_eq!(result.len(), 254);
        assert_eq!(result.first(), Some(&ip([10, 0, 0, 1])));
        assert_eq!(result.last(), Some(&ip([10, 0, 0, 254])));
    }

    #[test]
    fn separatori_misti() {
        let input = "10.0.0.1, 10.0.0.2\n10.0.0.3 10.0.0.4";
        assert_eq!(parse_ok(input).len(), 4);
    }

    #[test]
    fn commenti_e_righe_vuote_ignorati() {
        let input = "# solo un commento\n\n10.0.0.1 # commento in coda\n10.0.0.2";
        assert_eq!(parse_ok(input), vec![ip([10, 0, 0, 1]), ip([10, 0, 0, 2])]);
    }

    #[test]
    fn ordinamento_crescente_e_dedup() {
        let input = "10.0.0.2,10.0.0.1,10.0.0.2 10.0.0.1";
        assert_eq!(parse_ok(input), vec![ip([10, 0, 0, 1]), ip([10, 0, 0, 2])]);
    }

    #[test]
    fn input_vuoto() {
        assert_eq!(parse_ok(""), Vec::<IpAddr>::new());
        assert_eq!(parse_ok("  \n# nothing\n"), Vec::<IpAddr>::new());
    }

    #[test]
    fn input_non_validi_restituisce_invalid_target_senza_panic() {
        let invalid = [
            "999.1.1.1",
            "192.168.1.254-192.168.1.1",
            "10.0.0.1-999",
            "10.0.0.100-50",
            "10.0.0.0/33",
            "ciao mondo",
            "2001:db8::1",
            "10.0.0.1-2-3",
            "-",
        ];
        for input in invalid {
            let result = parse_targets(input);
            assert!(
                matches!(result, Err(CoreError::InvalidTarget { .. })),
                "atteso InvalidTarget per {input:?}, ottenuto {result:?}"
            );
        }
    }

    /// I messaggi d'errore del core sono testi fissi in inglese (T7.3):
    /// il token scritto dall'utente e il motivo, con il target in coda.
    #[test]
    fn messaggi_di_errore_in_inglese() {
        let err = parse_targets("999.1.1.1").expect_err("deve fallire");
        assert!(matches!(
            &err,
            CoreError::InvalidTarget {
                problem: TargetProblem::NotIpv4,
                ..
            }
        ));
        assert_eq!(
            err.to_string(),
            "invalid target 999.1.1.1: not a valid IPv4 address (only IPv4 is supported)"
        );
        let err = parse_targets("2001:db8::1").expect_err("deve fallire");
        assert_eq!(
            err.to_string(),
            "invalid target 2001:db8::1: not a valid IPv4 address (only IPv4 is supported)"
        );
        let err = parse_targets("10.0.0.0/33").expect_err("deve fallire");
        assert!(matches!(
            &err,
            CoreError::InvalidTarget {
                problem: TargetProblem::InvalidCidr,
                ..
            }
        ));
        assert_eq!(err.to_string(), "invalid target 10.0.0.0/33: invalid CIDR");
        let err = parse_targets("192.168.1.254-192.168.1.1").expect_err("deve fallire");
        assert!(matches!(
            &err,
            CoreError::InvalidTarget {
                problem: TargetProblem::InvalidRange,
                ..
            }
        ));
        assert_eq!(
            err.to_string(),
            "invalid target 192.168.1.254-192.168.1.1: invalid range"
        );
        let err = parse_targets("10.0.0.1-999").expect_err("deve fallire");
        assert_eq!(
            err.to_string(),
            "invalid target 10.0.0.1-999: invalid range"
        );
    }

    /// EmptyRange non si produce dal parsing (per /31 e /32 ipnet
    /// restituisce sempre degli host): si verifica il Display e il motivo
    /// costruendo l'errore direttamente.
    #[test]
    fn empty_range_display_e_motivo() {
        let err = CoreError::InvalidTarget {
            token: "10.0.0.0/31".to_string(),
            problem: TargetProblem::EmptyRange,
        };
        assert_eq!(err.to_string(), "invalid target 10.0.0.0/31: empty range");
        assert!(matches!(
            err,
            CoreError::InvalidTarget {
                problem: TargetProblem::EmptyRange,
                ..
            }
        ));
    }

    #[test]
    fn troppi_target_errore_prima_di_allocare() {
        assert!(matches!(
            parse_targets("0.0.0.0-255.255.255.255"),
            Err(CoreError::TooManyTargets(n)) if n == 4_294_967_296
        ));
        assert!(matches!(
            parse_targets("10.0.0.0/0"),
            Err(CoreError::TooManyTargets(_))
        ));
        assert!(matches!(
            parse_targets("10.0.0.0/8"),
            Err(CoreError::TooManyTargets(_))
        ));
    }

    #[test]
    fn esattamente_max_targets_ermo_accettato() {
        // 16 * 65536 = 1_048_576 = MAX_TARGETS: deve passare.
        let result = parse_ok("10.0.0.0-10.15.255.255");
        assert_eq!(result.len(), MAX_TARGETS);
    }

    proptest! {
        /// Per ogni range completo a-b generato: esattamente b-a+1 elementi,
        /// ordinati, unici e uguali all'atteso.
        #[test]
        fn proptest_range_completo(
            p1 in 0u8..=255, p2 in 0u8..=255, p3 in 0u8..=255,
            a in 0u8..=255, b in 0u8..=255,
        ) {
            let (lo, hi) = (a.min(b), a.max(b));
            let input = format!("{p1}.{p2}.{p3}.{lo}-{p1}.{p2}.{p3}.{hi}");
            let result = parse_targets(&input)?;
            prop_assert_eq!(result.len(), usize::from(hi) - usize::from(lo) + 1);
            prop_assert!(result.windows(2).all(|w| w[0] < w[1]));
            let expected: Vec<IpAddr> = (lo..=hi).map(|o| ip([p1, p2, p3, o])).collect();
            prop_assert_eq!(result, expected);
        }

        /// Per ogni range abbreviato a-b generato: stessi garanzie di sopra.
        #[test]
        fn proptest_range_abbreviato(
            p1 in 0u8..=255, p2 in 0u8..=255, p3 in 0u8..=255,
            a in 0u8..=255, b in 0u8..=255,
        ) {
            let (lo, hi) = (a.min(b), a.max(b));
            let input = format!("{p1}.{p2}.{p3}.{lo}-{hi}");
            let result = parse_targets(&input)?;
            prop_assert_eq!(result.len(), usize::from(hi) - usize::from(lo) + 1);
            prop_assert!(result.windows(2).all(|w| w[0] < w[1]));
            let expected: Vec<IpAddr> = (lo..=hi).map(|o| ip([p1, p2, p3, o])).collect();
            prop_assert_eq!(result, expected);
        }

        /// Per ogni prefisso da /16 a /30: il numero di indirizzi e
        /// 2^(32-p) - 2 e non compaiono ne la rete ne il broadcast.
        #[test]
        fn proptest_cidr_solo_host(
            p1 in 0u8..=255, p2 in 0u8..=255, p3 in 0u8..=255, p4 in 0u8..=255,
            prefix in 16u8..=30,
        ) {
            let input = format!("{p1}.{p2}.{p3}.{p4}/{prefix}");
            let net = Ipv4Net::from_str(&input).expect("CIDR valido");
            let result = parse_targets(&input)?;
            let expected_count = (1u32 << (32 - u32::from(prefix))) - 2;
            prop_assert_eq!(result.len(), expected_count as usize);
            let network = IpAddr::from(net.network());
            let broadcast = IpAddr::from(net.broadcast());
            prop_assert!(!result.contains(&network), "rete presente: {input}");
            prop_assert!(!result.contains(&broadcast), "broadcast presente: {input}");
            prop_assert!(result.windows(2).all(|w| w[0] < w[1]));
        }
    }
}
