//! Vendor del MAC dal database OUI incorporato.
//!
//! Il database (`data/oui.tsv`, righe "AABBCC<TAB>Nome") viene caricato una
//! sola volta in un `OnceLock` alla prima richiesta. Il fetcher `vendor`
//! riusa `resolve_mac` (vedi `mac`): il MAC viene dalla tabella ARP
//! condivisa (anche da `--arp-file`), con fallback su `arp -n` solo su
//! macOS. Senza MAC non c'è niente da cercare. Il fetcher non va mai in
//! panic: ogni caso assente produce `NotAvailable`.

use crate::{
    fetcher::{Fetcher, ScanContext},
    i18n::VALUE_PRIVATE_MAC,
    result::FetchValue,
};
use async_trait::async_trait;
use std::{collections::HashMap, net::IpAddr, sync::OnceLock, time::Duration};

use super::mac::resolve_mac;

/// Database dei vendor OUI: prefisso di 3 byte -> nome del vendor.
pub struct Oui {
    map: HashMap<[u8; 3], String>,
}

impl Oui {
    /// Costruisce il database da un testo TSV con righe "AABBCC<TAB>Nome".
    /// Le righe vuote, senza tab, con prefisso non esagonale di 6 cifre o
    /// con nome vuoto vengono ignorate. In caso di prefisso duplicato vince
    /// la prima occorrenza.
    pub fn from_tsv(text: &str) -> Oui {
        let mut map = HashMap::new();
        for line in text.lines() {
            let Some((prefix, name)) = line.split_once('\t') else {
                continue;
            };
            let prefix = prefix.trim();
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            let Some(bytes) = parse_prefix(prefix) else {
                continue;
            };
            map.entry(bytes).or_insert_with(|| name.to_string());
        }
        Oui { map }
    }

    /// Restituisce il nome del vendor del MAC `mac` (formato
    /// `aa:bb:cc:dd:ee:ff`, cifre esadecimali indifferentemente maiuscole o
    /// minuscole) usando i primi 3 ottetti. `None` se il MAC non e valido o
    /// il prefisso non e nel database.
    pub fn vendor(&self, mac: &str) -> Option<&str> {
        let prefix = first_three_octets(mac)?;
        self.map.get(&prefix).map(String::as_str)
    }
}

/// Converte un prefisso OUI di 6 cifre esadecimali nei 3 byte corrispondenti.
/// `None` se la stringa non e di 6 caratteri esadecimali.
fn parse_prefix(prefix: &str) -> Option<[u8; 3]> {
    if prefix.len() != 6 || !prefix.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0u8; 3];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&prefix[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

/// Estrae i primi 3 ottetti di un MAC in formato `aa:bb:cc:dd:ee:ff`
/// (esadecimali, maiuscole o minuscole). Validazione completa dei 6 ottetti:
/// `None` se il formato non e valido.
fn first_three_octets(mac: &str) -> Option<[u8; 3]> {
    let octets: Vec<&str> = mac.split(':').collect();
    if octets.len() != 6 {
        return None;
    }
    let mut bytes = [0u8; 3];
    for (index, octet) in octets.iter().enumerate() {
        if octet.is_empty() || octet.len() > 2 || !octet.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        if index < 3 {
            bytes[index] = u8::from_str_radix(octet, 16).ok()?;
        }
    }
    Some(bytes)
}

/// True se il MAC e "localmente amministrato": bit 0x02 del primo ottetto
/// impostato (es. `02:...` e `a2:...` -> true, `00:50:56:...` -> false).
/// Sono i MAC usati dai dispositivi per indirizzi privati/casuali. Un MAC non
/// valido produce `false`.
pub fn is_locally_administered(mac: &str) -> bool {
    let first = mac.split(':').next().unwrap_or("");
    if first.is_empty() || first.len() > 2 || !first.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    match u8::from_str_radix(first, 16) {
        Ok(value) => value & 0x02 != 0,
        Err(_) => false,
    }
}

/// Database OUI incorporato, caricato una sola volta alla prima richiesta.
static OUI: OnceLock<Oui> = OnceLock::new();

/// Restituisce il database OUI incorporato, inizializzandolo alla prima
/// chiamata con il file `data/oui.tsv` incluso a tempo di compilazione.
fn database() -> &'static Oui {
    OUI.get_or_init(|| Oui::from_tsv(include_str!("../../data/oui.tsv")))
}

/// Traduce un MAC nel valore da restituire: MAC localmente amministrato ->
/// testo neutro `i18n::VALUE_PRIVATE_MAC`; vendor noto -> nome del vendor;
/// altrimenti `NotAvailable`. Funzione pura, testabile senza rete.
fn value_for_mac(mac: &str) -> FetchValue {
    if is_locally_administered(mac) {
        return FetchValue::Text(VALUE_PRIVATE_MAC.to_string());
    }
    match database().vendor(mac) {
        Some(name) => FetchValue::Text(name.to_string()),
        None => FetchValue::NotAvailable,
    }
}

/// Vendor del dispositivo: cerca il MAC nella tabella ARP (vedi `mac`) e ne
/// restituisce il nome dal database OUI incorporato.
pub struct VendorFetcher;

#[async_trait]
impl Fetcher for VendorFetcher {
    fn name(&self) -> &'static str {
        "vendor"
    }

    /// Chiama `resolve_mac` (tabella ARP condivisa, vedi `mac`) con timeout
    /// `ctx.config.timeout_ms` e rispetto del CancellationToken. Senza MAC
    /// (o su cancellazione) ritorna `NotAvailable`; con un MAC localmente
    /// amministrato ritorna il testo neutro `i18n::VALUE_PRIVATE_MAC`; con un
    /// vendor noto il suo nome; prefisso sconosciuto -> `NotAvailable`. Non va
    /// mai in panic.
    async fn fetch(&self, ip: IpAddr, ctx: &ScanContext) -> FetchValue {
        let timeout = Duration::from_millis(ctx.config.timeout_ms.max(1));
        // `biased` con la cancellazione per prima: alla cancellazione si
        // ritorna subito NotAvailable, anche se il MAC fosse gia pronto.
        let mac = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => None,
            mac = resolve_mac(ip, ctx, timeout) => mac,
        };
        match mac {
            Some(mac) => value_for_mac(&mac),
            None => FetchValue::NotAvailable,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ScanConfig;
    use crate::fetchers::arp_table::unique_arp_file;
    use std::net::Ipv6Addr;
    use std::path::PathBuf;
    use std::time::Instant;
    use tokio_util::sync::CancellationToken;

    fn context(timeout_ms: u64) -> ScanContext {
        ScanContext {
            config: ScanConfig {
                timeout_ms,
                ..ScanConfig::default()
            },
            cancel: CancellationToken::new(),
        }
    }

    fn ipv4(octets: [u8; 4]) -> IpAddr {
        IpAddr::from(octets)
    }

    // ---- Oui::from_tsv / Oui::vendor ----

    #[test]
    fn from_tsv_ignora_righe_vuote_e_malformate() {
        // Tre righe valide piu: riga vuota, riga senza tab, prefisso non
        // esagonale, nome vuoto.
        let text = "AABBCC\tVendor Uno\n\
                    DDEEFF\tVendor Due\n\
                    001122\tVendor Tre\n\
                    \n\
                    riga_senza_tab\n\
                    G1H2I3\tPrefisso non esagonale\n\
                    334455\t\n";
        let oui = Oui::from_tsv(text);
        assert_eq!(oui.vendor("aa:bb:cc:dd:ee:ff"), Some("Vendor Uno"));
        assert_eq!(oui.vendor("dd:ee:ff:00:00:00"), Some("Vendor Due"));
        assert_eq!(oui.vendor("00:11:22:33:44:55"), Some("Vendor Tre"));
        // Prefissi delle righe malformate: assenti.
        assert_eq!(oui.vendor("g1:h2:i3:00:00:00"), None);
        assert_eq!(oui.vendor("33:44:55:00:00:00"), None);
        assert_eq!(oui.vendor("ff:ff:ff:00:00:00"), None);
    }

    #[test]
    fn vendor_accetta_maiuscole_e_minuscole() {
        let oui = Oui::from_tsv("AABBCC\tVendor Uno\n");
        assert_eq!(oui.vendor("aa:bb:cc:dd:ee:ff"), Some("Vendor Uno"));
        assert_eq!(oui.vendor("AA:BB:CC:DD:EE:FF"), Some("Vendor Uno"));
        assert_eq!(oui.vendor("Aa:Bb:Cc:Dd:Ee:Ff"), Some("Vendor Uno"));
    }

    #[test]
    fn vendor_mac_non_validi_none() {
        let oui = Oui::from_tsv("AABBCC\tVendor Uno\n");
        assert_eq!(oui.vendor(""), None);
        assert_eq!(oui.vendor("aa:bb"), None); // meno di 6 ottetti
        assert_eq!(oui.vendor("aa:bb:cc:dd:ee:ff:00"), None); // 7 ottetti
        assert_eq!(oui.vendor("gg:bb:cc:dd:ee:ff"), None); // non esadecimale
        assert_eq!(oui.vendor("aaabbccddeeff"), None); // senza separatori
        assert_eq!(oui.vendor("aa:bb:cc:dd:ee:123"), None); // ottetto di 3 cifre
    }

    // ---- is_locally_administered ----

    #[test]
    fn is_locally_administered_sui_tre_esempi() {
        assert!(is_locally_administered("02:00:00:00:00:01"));
        assert!(is_locally_administered("a2:00:00:00:00:01"));
        assert!(!is_locally_administered("00:50:56:00:00:01"));
    }

    #[test]
    fn is_locally_administered_input_non_valido_false() {
        assert!(!is_locally_administered(""));
        assert!(!is_locally_administered("gg:00:00:00:00:01"));
        assert!(!is_locally_administered("100:00:00:00:00:01")); // 3 cifre
    }

    // ---- database incorporato ----

    #[test]
    fn database_almeno_diecimila_voci() {
        assert!(
            database().map.len() >= 10_000,
            "attese almeno 10.000 voci, trovate {}",
            database().map.len()
        );
    }

    #[test]
    fn database_contiene_vmware_e_raspberry() {
        let vmware = database()
            .vendor("00:50:56:00:00:01")
            .expect("prefisso 00:50:56 nel database")
            .to_lowercase();
        assert!(
            vmware.contains("vmware"),
            "atteso 'vmware', ottenuto {vmware}"
        );
        let raspberry = database()
            .vendor("b8:27:eb:00:00:01")
            .expect("prefisso b8:27:eb nel database")
            .to_lowercase();
        assert!(
            raspberry.contains("raspberry"),
            "atteso 'raspberry', ottenuto {raspberry}"
        );
    }

    // ---- value_for_mac ----

    #[test]
    fn value_mac_localmente_amministrato_testo_privato() {
        assert_eq!(
            value_for_mac("02:00:00:00:00:01"),
            FetchValue::Text(VALUE_PRIVATE_MAC.to_string())
        );
        assert_eq!(
            value_for_mac("a2:bb:cc:dd:ee:ff"),
            FetchValue::Text(VALUE_PRIVATE_MAC.to_string())
        );
    }

    #[test]
    fn value_vendor_noto_testo_col_nome() {
        match value_for_mac("00:50:56:00:00:01") {
            FetchValue::Text(nome) => assert!(nome.to_lowercase().contains("vmware")),
            altro => panic!("atteso Text, ottenuto {altro:?}"),
        }
    }

    #[test]
    fn value_prefisso_sconosciuto_not_available() {
        // fc:dc:00 non e localmente amministrato (0xfc & 0x02 == 0) e il
        // prefisso FCDC00 non e nel database (verificato su oui.tsv).
        assert_eq!(value_for_mac("fc:dc:00:00:00:01"), FetchValue::NotAvailable);
    }

    // ---- VendorFetcher ----

    #[test]
    fn name_e_stabile() {
        assert_eq!(VendorFetcher.name(), "vendor");
    }

    #[tokio::test]
    async fn fetch_cancellato_not_available() {
        // Token gia cancellato: nessuna esecuzione di arp, NotAvailable.
        let ctx = context(5000);
        ctx.cancel.cancel();
        let value = VendorFetcher.fetch(ipv4([192, 168, 1, 1]), &ctx).await;
        assert_eq!(value, FetchValue::NotAvailable);
    }

    #[tokio::test]
    async fn fetch_loopback_nessun_panic_e_not_available() {
        // Su macOS `arp -n 127.0.0.1` riporta "-- no entry"; sulle altre
        // piattaforme lookup_mac esce subito. In ogni caso: nessun panic e
        // NotAvailable.
        let ctx = context(1000);
        let value = VendorFetcher.fetch(ipv4([127, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::NotAvailable);
    }

    #[tokio::test]
    async fn fetch_ipv6_nessun_panic_e_not_available() {
        let ctx = context(1000);
        let value = VendorFetcher
            .fetch(IpAddr::from(Ipv6Addr::LOCALHOST), &ctx)
            .await;
        assert_eq!(value, FetchValue::NotAvailable);
    }

    // ---- VendorFetcher con tabella ARP condivisa (T6.11c-bis) ----

    /// Contesto per i test con file ARP: timeout breve.
    fn context_with_arp_file(timeout_ms: u64, arp_file: PathBuf) -> ScanContext {
        ScanContext {
            config: ScanConfig {
                timeout_ms,
                arp_file: Some(arp_file),
                ..ScanConfig::default()
            },
            cancel: CancellationToken::new(),
        }
    }

    /// a. Voce ARP completa nel file indicato con prefisso OUI reale
    /// (00:1B:44 = SanDisk, presente in data/oui.tsv) e ottetti finali
    /// inventati: il vendor viene letto dal database incorporato.
    #[tokio::test]
    async fn fetch_arp_file_vendor_noto() {
        let path = unique_arp_file("vendor-hit");
        std::fs::write(
            &path,
            "? (192.0.2.1) at 00:1B:44:0:0:1 on en0 ifscope [ethernet]\n",
        )
        .expect("scrittura file ARP");
        let ctx = context_with_arp_file(1000, path.clone());
        let value = VendorFetcher.fetch(ipv4([192, 0, 2, 1]), &ctx).await;
        match value {
            FetchValue::Text(nome) => assert!(
                nome.to_lowercase().contains("sandisk"),
                "atteso un nome SanDisk, ottenuto {nome}"
            ),
            altro => panic!("atteso Text, ottenuto {altro:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    /// b. MAC localmente amministrato (2:0:0:0:0:1) nel file: il vendor e
    /// il testo neutro `i18n::VALUE_PRIVATE_MAC`.
    #[tokio::test]
    async fn fetch_arp_file_mac_privato() {
        let path = unique_arp_file("vendor-private");
        std::fs::write(
            &path,
            "? (192.0.2.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n",
        )
        .expect("scrittura file ARP");
        let ctx = context_with_arp_file(1000, path.clone());
        let value = VendorFetcher.fetch(ipv4([192, 0, 2, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Text(VALUE_PRIVATE_MAC.to_string()));
        let _ = std::fs::remove_file(&path);
    }

    /// c. IP assente dal file ARP: nessuna voce, NotAvailable. Su macOS
    /// viene eseguito anche il fallback `arp -n <ip>`: per gli IP di
    /// documentazione risponde senza voce.
    #[tokio::test]
    async fn fetch_arp_file_ip_assente_not_available() {
        let path = unique_arp_file("vendor-miss");
        std::fs::write(
            &path,
            "? (192.0.2.1) at 00:1B:44:0:0:1 on en0 ifscope [ethernet]\n",
        )
        .expect("scrittura file ARP");
        let ctx = context_with_arp_file(1000, path.clone());
        let value = VendorFetcher.fetch(ipv4([192, 0, 2, 2]), &ctx).await;
        assert_eq!(value, FetchValue::NotAvailable);
        let _ = std::fs::remove_file(&path);
    }

    /// d. Cancellazione durante la lettura: NotAvailable subito, senza
    /// attendere la tabella ne il fallback.
    #[tokio::test]
    async fn fetch_cancellato_durante_la_lettura_not_available_subito() {
        let ctx = context(5000);
        let cancel = ctx.cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancel.cancel();
        });
        let start = Instant::now();
        // Reserved address (240.0.0.0/4): it can never appear in the system
        // ARP table, so the outcome is NotAvailable regardless of the
        // network. A VPN can route documentation ranges and make a host
        // answer, which would break the expectation (T8.3).
        let value = VendorFetcher.fetch(ipv4([240, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::NotAvailable);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "la cancellazione deve terminare subito: {:?}",
            start.elapsed()
        );
    }
}
