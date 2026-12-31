//! Indirizzo MAC dalla tabella ARP condivisa (T6.11c).
//!
//! Prima usa la tabella ARP condivisa (`arp_table_for`): il file indicato
//! da `arp_file` oppure la tabella di sistema (macOS `/usr/sbin/arp -an`,
//! Linux `/proc/net/arp`, Windows `ARP.EXE -a`). Se la tabella non
//! contiene l'IP, solo su macOS si ripiega sul vecchio `/usr/sbin/arp -n
//! <ip>` (processo separato, nessuna shell, argomenti separati,
//! `kill_on_drop(true)`). Ogni errore (IPv6, timeout, output anomalo,
//! tabella illeggibile) produce `NotAvailable`: il fetcher non va mai in
//! panic.

use crate::{
    fetcher::{Fetcher, ScanContext},
    result::FetchValue,
};
use async_trait::async_trait;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tracing::debug;

use super::arp_table::{arp_table_for, ARP_SETTLE};

/// Numero massimo di byte letti dall'output di `arp` (64 KB).
const MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Normalizza un MAC in forma `aa:bb:cc:dd:ee:ff` (6 ottetti da 1-2 cifre
/// esadecimali, separati da ':', due cifre minuscole). Esempio:
/// `"1:0:5e:0:0:fb"` -> `"01:00:5e:00:00:fb"`. Ogni altro formato
/// (numero di ottetti sbagliato, cifre non esadecimali, ottetti di piu
/// di 2 cifre) produce `None`.
pub fn normalize_mac(raw: &str) -> Option<String> {
    let octets: Vec<&str> = raw.split(':').collect();
    if octets.len() != 6 {
        return None;
    }
    let mut normalized = String::with_capacity(17);
    for (index, octet) in octets.iter().enumerate() {
        if octet.is_empty() || octet.len() > 2 || !octet.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let value = u8::from_str_radix(octet, 16).ok()?;
        if index > 0 {
            normalized.push(':');
        }
        normalized.push_str(&format!("{value:02x}"));
    }
    Some(normalized)
}

/// Formatta 6 byte come `aa:bb:cc:dd:ee:ff` (ottetti in due cifre
/// minuscole, separati da ':'). Funzione pura, testabile.
fn format_mac(bytes: [u8; 6]) -> String {
    let mut out = String::with_capacity(17);
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            out.push(':');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Estrae il MAC dell'`ip` dall'output di `arp -n`. Cerca la riga che
/// contiene `(<ip>)` e legge il token che segue la parola "at" (non conta
/// i campi dalla fine: dopo l'interfaccia possono comparire parole extra
/// come "permanent"). Ritorna il MAC normalizzato, oppure `None` se la
/// riga manca, il MAC e `(incomplete)` o il token non e un MAC valido.
pub fn parse_arp_output(output: &str, ip: IpAddr) -> Option<String> {
    let marker = format!("({ip})");
    for line in output.lines() {
        if !line.contains(&marker) {
            continue;
        }
        let mut previous_was_at = false;
        for token in line.split_whitespace() {
            if previous_was_at {
                return normalize_mac(token);
            }
            previous_was_at = token == "at";
        }
        // Riga con l'IP ma senza la parola "at" (es. "-- no entry"):
        // nessuna voce ARP valida per questo IP.
        return None;
    }
    None
}

/// Cerca il MAC dell'`ip` nella tabella ARP. Funziona solo su macOS e solo
/// per IPv4: negli altri casi ritorna `None`. Esegue `/usr/sbin/arp -n <ip>`
/// dentro `tokio::time::timeout`, legge al massimo 64 KB di output e passa
/// il risultato a `parse_arp_output`.
pub(crate) async fn lookup_mac(ip: IpAddr, timeout: Duration) -> Option<String> {
    if !cfg!(target_os = "macos") || !ip.is_ipv4() {
        return None;
    }
    match tokio::time::timeout(timeout, run_arp(ip)).await {
        Ok(Ok(output)) => parse_arp_output(&output, ip),
        Ok(Err(err)) => {
            debug!(%ip, "esecuzione di arp fallita: {err}");
            None
        }
        Err(_) => {
            debug!(%ip, "timeout di {timeout:?} scaduto durante arp -n");
            None
        }
    }
}

/// Esegue `/usr/sbin/arp -n <ip>` (percorso assoluto, argomenti separati,
/// nessuna shell) e ne legge l'output fino a 64 KB. Il processo viene
/// ucciso se il future viene scartato (`kill_on_drop`).
async fn run_arp(ip: IpAddr) -> std::io::Result<String> {
    let mut child = tokio::process::Command::new("/usr/sbin/arp")
        .arg("-n")
        .arg(ip.to_string())
        .kill_on_drop(true)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("stdout di arp non disponibile"))?;
    let mut output = Vec::new();
    let mut chunk = [0u8; 4096];
    while output.len() < MAX_OUTPUT_BYTES {
        let read = stdout.read(&mut chunk).await?;
        if read == 0 {
            break; // EOF: arp ha terminato la scrittura.
        }
        output.extend_from_slice(&chunk[..read]);
    }
    let _ = child.wait().await; // raccoglie il processo; lo stato non conta
    Ok(String::from_utf8_lossy(&output).into_owned())
}

/// Indirizzo MAC dalla tabella ARP condivisa (IPv4).
pub struct MacFetcher;

/// Risolve il MAC dell'`ip`: prima la tabella ARP condivisa (file indicato
/// da `arp_file` o tabella di sistema), poi — solo su macOS — il lookup
/// diretto `arp -n <ip>`. Per la tabella condivisa non si attende
/// l'assestamento ARP: il `probed_at` viene anticipato di ARP_SETTLE cosi
/// la lettura usa subito la tabella corrente. Ritorna `None` se il MAC non
/// e disponibile (IPv6, tabella senza voce, errore, timeout).
pub(crate) async fn resolve_mac(
    ip: IpAddr,
    ctx: &ScanContext,
    timeout: Duration,
) -> Option<String> {
    let IpAddr::V4(ipv4) = ip else {
        return None;
    };
    // a. Tabella condivisa (arp_file o sistema): nessuna attesa di
    // assestamento, probed_at e stato di ARP_SETTLE.
    let now = Instant::now();
    let probed_at = now.checked_sub(ARP_SETTLE).unwrap_or(now);
    if let Some(table) = arp_table_for(probed_at, ctx).await {
        if let Some(mac) = table.mac(ipv4) {
            return Some(format_mac(mac));
        }
    }
    // b. Fallback solo su macOS: `arp -n <ip>`.
    if cfg!(target_os = "macos") {
        return lookup_mac(ip, timeout).await;
    }
    // c. Nessun altro metodo disponibile.
    None
}

#[async_trait]
impl Fetcher for MacFetcher {
    fn name(&self) -> &'static str {
        "mac"
    }

    /// Legge il MAC dalla tabella ARP condivisa (file o sistema) e, solo su
    /// macOS, dal lookup diretto `arp -n <ip>`. Rispetta il timeout
    /// `ctx.config.timeout_ms` e il CancellationToken: alla cancellazione
    /// (o su IPv6, errore, timeout, dato assente) ritorna `NotAvailable`.
    /// L'opzione `arp_detect` non conta: riguarda solo il riconoscimento
    /// degli host vivi, non la lettura del MAC.
    async fn fetch(&self, ip: IpAddr, ctx: &ScanContext) -> FetchValue {
        let timeout = Duration::from_millis(ctx.config.timeout_ms.max(1));
        // `biased` con la cancellazione per prima: alla cancellazione si
        // ritorna subito NotAvailable, anche se la tabella fosse gia pronta.
        let mac = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => None,
            mac = resolve_mac(ip, ctx, timeout) => mac,
        };
        match mac {
            Some(mac) => FetchValue::Text(mac),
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

    // ---- normalize_mac ----

    #[test]
    fn normalize_mac_ottetti_a_una_cifra() {
        // Esempio reale dal Mac dell'utente.
        assert_eq!(
            normalize_mac("1:0:5e:0:0:fb"),
            Some("01:00:5e:00:00:fb".to_string())
        );
    }

    #[test]
    fn normalize_mac_gia_normale_invariato() {
        assert_eq!(
            normalize_mac("60:a6:c5:76:e3:87"),
            Some("60:a6:c5:76:e3:87".to_string())
        );
    }

    #[test]
    fn normalize_mac_casi_non_validi() {
        // Meno di 6 ottetti, piu di 6, cifre non esadecimali, ottetti di
        // 3 cifre, vuoto, senza separatori, separatori doppi.
        assert_eq!(normalize_mac("60:a6:c5:76:e3"), None);
        assert_eq!(normalize_mac("60:a6:c5:76:e3:87:01"), None);
        assert_eq!(normalize_mac("gg:a6:c5:76:e3:87"), None);
        assert_eq!(normalize_mac("60:a6:c5:76:e3:870"), None);
        assert_eq!(normalize_mac(""), None);
        assert_eq!(normalize_mac("60a6c576e387"), None);
        assert_eq!(normalize_mac("60::a6:c5:76:e3:87"), None);
    }

    // ---- parse_arp_output ----

    #[test]
    fn parse_riga_reale_del_router() {
        // Output reale copiato dal Mac dell'utente.
        let output = "? (192.168.1.1) at 60:a6:c5:76:e3:87 on en0 ifscope [ethernet]\n";
        assert_eq!(
            parse_arp_output(output, ipv4([192, 168, 1, 1])),
            Some("60:a6:c5:76:e3:87".to_string())
        );
    }

    #[test]
    fn parse_riga_reale_multicast_con_permanent() {
        // Output reale: ottetti a una cifra da normalizzare e la parola
        // "permanent" dopo l'interfaccia non deve rompere il parsing.
        let output = "? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]\n";
        assert_eq!(
            parse_arp_output(output, ipv4([224, 0, 0, 251])),
            Some("01:00:5e:00:00:fb".to_string())
        );
    }

    #[test]
    fn parse_ottetti_a_una_cifra_normalizzati() {
        // Formato documentato di macOS costruito a mano.
        let output = "? (192.168.1.8) at a:bb:c:dd:ee:f on en0 ifscope [ethernet]\n";
        assert_eq!(
            parse_arp_output(output, ipv4([192, 168, 1, 8])),
            Some("0a:bb:0c:dd:ee:0f".to_string())
        );
    }

    #[test]
    fn parse_incomplete_none() {
        let output = "? (192.168.1.99) at (incomplete) on en0 ifscope [ethernet]\n";
        assert_eq!(parse_arp_output(output, ipv4([192, 168, 1, 99])), None);
    }

    #[test]
    fn parse_no_entry_none() {
        let output = "192.168.1.77 (192.168.1.77) -- no entry\n";
        assert_eq!(parse_arp_output(output, ipv4([192, 168, 1, 77])), None);
    }

    #[test]
    fn parse_ip_diverso_da_quello_richiesto_none() {
        let output = "? (192.168.1.1) at 60:a6:c5:76:e3:87 on en0 ifscope [ethernet]\n";
        assert_eq!(parse_arp_output(output, ipv4([192, 168, 1, 2])), None);
    }

    #[test]
    fn parse_output_vuoto_none() {
        assert_eq!(parse_arp_output("", ipv4([192, 168, 1, 1])), None);
    }

    #[test]
    fn parse_mac_non_valida_none() {
        // Ottetti non esadecimali e piu di 6 ottetti.
        let output = "? (192.168.1.5) at gg:hh:c5:76:e3:87 on en0 ifscope [ethernet]\n";
        assert_eq!(parse_arp_output(output, ipv4([192, 168, 1, 5])), None);
        let output = "? (192.168.1.5) at 1:2:3:4:5:6:7 on en0 ifscope [ethernet]\n";
        assert_eq!(parse_arp_output(output, ipv4([192, 168, 1, 5])), None);
    }

    #[test]
    fn parse_due_rige_usa_quella_dell_ip_richiesto() {
        // La prima riga e per un altro IP: si usa quella dell'IP richiesto.
        let output = "? (192.168.1.1) at 60:a6:c5:76:e3:87 on en0 ifscope [ethernet]\n\
                      ? (192.168.1.2) at 1:2:3:4:5:6 on en0 ifscope [ethernet]\n";
        assert_eq!(
            parse_arp_output(output, ipv4([192, 168, 1, 2])),
            Some("01:02:03:04:05:06".to_string())
        );
    }

    // ---- lookup_mac ----

    #[tokio::test]
    async fn lookup_ipv6_sempre_none() {
        // Su qualsiasi piattaforma: IPv6 non e supportato.
        let value = lookup_mac(IpAddr::from(Ipv6Addr::LOCALHOST), Duration::from_secs(1)).await;
        assert_eq!(value, None);
    }

    #[tokio::test]
    async fn lookup_loopback_nessun_panic() {
        // Su macOS `arp -n 127.0.0.1` riporta "-- no entry" (verificato);
        // sulle altre piattaforme lookup_mac esce subito. In ogni caso:
        // nessun panic e nessun risultato.
        let value = lookup_mac(ipv4([127, 0, 0, 1]), Duration::from_secs(2)).await;
        assert_eq!(value, None);
    }

    // ---- MacFetcher ----

    #[tokio::test]
    async fn fetch_loopback_nessun_panic_e_not_available() {
        // Criterio di accettazione: fetch su 127.0.0.1 non va in panic e
        // ritorna NotAvailable.
        let ctx = context(1000);
        let value = MacFetcher.fetch(ipv4([127, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::NotAvailable);
    }

    #[tokio::test]
    async fn fetch_cancellato_not_available() {
        // Token gia cancellato: nessuna esecuzione di arp, NotAvailable.
        let ctx = context(5000);
        ctx.cancel.cancel();
        let value = MacFetcher.fetch(ipv4([192, 168, 1, 1]), &ctx).await;
        assert_eq!(value, FetchValue::NotAvailable);
    }

    #[test]
    fn name_e_stabile() {
        assert_eq!(MacFetcher.name(), "mac");
    }

    // ---- format_mac ----

    #[test]
    fn format_mac_byte_iniziali_zero() {
        // Byte a zero iniziale: ogni ottetto va formattato su due cifre.
        assert_eq!(format_mac([0x02, 0, 0, 0, 0, 0x01]), "02:00:00:00:00:01");
    }

    #[test]
    fn format_mac_caso_generale() {
        assert_eq!(
            format_mac([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            "aa:bb:cc:dd:ee:ff"
        );
    }

    // ---- MacFetcher con tabella ARP condivisa (T6.11c) ----

    /// Contesto per i test con file ARP: timeout breve.
    fn context_with_arp_file(timeout_ms: u64, arp_detect: bool, arp_file: PathBuf) -> ScanContext {
        ScanContext {
            config: ScanConfig {
                timeout_ms,
                arp_detect,
                arp_file: Some(arp_file),
                ..ScanConfig::default()
            },
            cancel: CancellationToken::new(),
        }
    }

    /// Voce ARP completa nel file indicato: il MAC viene letto e
    /// normalizzato (2:0:0:0:0:1 -> 02:00:00:00:00:01).
    #[tokio::test]
    async fn fetch_arp_file_con_voce_completa() {
        let path = unique_arp_file("mac-hit");
        std::fs::write(
            &path,
            "? (192.0.2.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n",
        )
        .expect("scrittura file ARP");
        let ctx = context_with_arp_file(1000, true, path.clone());
        let value = MacFetcher.fetch(ipv4([192, 0, 2, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Text("02:00:00:00:00:01".to_string()));
        let _ = std::fs::remove_file(&path);
    }

    /// Con `arp_detect` disattivato il MAC si legge comunque: l'opzione
    /// riguarda solo il riconoscimento degli host vivi, non la lettura del
    /// MAC.
    #[tokio::test]
    async fn fetch_arp_file_con_arp_detect_disattivato_legge_il_mac() {
        let path = unique_arp_file("mac-off");
        std::fs::write(
            &path,
            "? (192.0.2.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n",
        )
        .expect("scrittura file ARP");
        let ctx = context_with_arp_file(1000, false, path.clone());
        let value = MacFetcher.fetch(ipv4([192, 0, 2, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Text("02:00:00:00:00:01".to_string()));
        let _ = std::fs::remove_file(&path);
    }

    /// Stesso file ma IP diverso: nessuna voce nella tabella. Su macOS
    /// viene eseguito anche il fallback `arp -n <ip>`: per gli IP di
    /// documentazione risponde senza voce, quindi NotAvailable
    /// su qualsiasi piattaforma.
    #[tokio::test]
    async fn fetch_arp_file_ip_diverso_not_available() {
        let path = unique_arp_file("mac-miss");
        std::fs::write(
            &path,
            "? (192.0.2.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n",
        )
        .expect("scrittura file ARP");
        let ctx = context_with_arp_file(1000, true, path.clone());
        let value = MacFetcher.fetch(ipv4([192, 0, 2, 2]), &ctx).await;
        assert_eq!(value, FetchValue::NotAvailable);
        let _ = std::fs::remove_file(&path);
    }

    /// Cancellazione durante la lettura: NotAvailable subito, senza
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
        let value = MacFetcher.fetch(ipv4([240, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::NotAvailable);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "la cancellazione deve terminare subito: {:?}",
            start.elapsed()
        );
    }

    /// Test manuale (fuori dalla CI): richiede una LAN reale.
    /// Eseguire con:
    ///   NETWARD_TEST_IP=<ip della tua LAN> cargo test -p netward-core -- --ignored --nocapture
    /// L'IP e letto dalla variabile d'ambiente NETWARD_TEST_IP: se assente
    /// (o non e un IP valido) il test stampa un messaggio e termina senza
    /// fallire, cosi resta utilizzabile su qualsiasi rete.
    #[tokio::test]
    #[ignore]
    async fn fetch_ip_reale_della_lan() {
        // IP letto dall'ambiente: il test non dipende da una rete specifica.
        let Some(raw_ip) = std::env::var("NETWARD_TEST_IP").ok() else {
            println!("NETWARD_TEST_IP non impostata: test manuale saltato (impostalo su un IP della tua LAN)");
            return;
        };
        let Ok(ip) = raw_ip.trim().parse::<IpAddr>() else {
            println!("NETWARD_TEST_IP non e un IP valido ({raw_ip:?}): test manuale saltato");
            return;
        };

        // Warm-up: la voce ARP puo essere scaduta (macOS la rimuove e
        // `arp -n <ip>` non la rigenera), quindi un ping la ripopola.
        // Il ping e fatto solo qui nel test; se fallisce ne stampiamo
        // l'esito (codice e stderr) prima di arrivare alle asserzioni.
        let ping = tokio::process::Command::new("/sbin/ping")
            .arg("-c")
            .arg("1")
            .arg("-t")
            .arg("2")
            .arg(ip.to_string())
            .kill_on_drop(true)
            .output()
            .await;
        match ping {
            Ok(out) => {
                if out.status.code() != Some(0) {
                    println!(
                        "ping di warm-up fallito (exit {:?}, stderr: {})",
                        out.status.code(),
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
            }
            Err(err) => println!("ping di warm-up non eseguibile: {err}"),
        }

        // Il fetch deve restituire un MAC nel formato aa:bb:cc:dd:ee:ff.
        let ctx = context(2000);
        let value = MacFetcher.fetch(ip, &ctx).await;
        println!("MacFetcher su {ip}: {value:?}");
        match value {
            FetchValue::Text(mac) => {
                assert_eq!(mac.len(), 17, "formato atteso aa:bb:cc:dd:ee:ff");
                let octets: Vec<&str> = mac.split(':').collect();
                assert_eq!(octets.len(), 6);
                for octet in octets {
                    assert_eq!(octet.len(), 2);
                    assert!(octet.chars().all(|c| c.is_ascii_hexdigit()));
                }
            }
            FetchValue::NotAvailable => {
                // Nessun MAC: includiamo l'output grezzo di `arp -n <ip>`
                // per capire la causa (voce assente, incomplete, ecc.).
                let arp = tokio::process::Command::new("/usr/sbin/arp")
                    .arg("-n")
                    .arg(ip.to_string())
                    .kill_on_drop(true)
                    .output()
                    .await;
                let arp_out = match arp {
                    Ok(out) => String::from_utf8_lossy(&out.stdout).into_owned(),
                    Err(err) => format!("<arp non eseguibile: {err}>"),
                };
                panic!(
                    "atteso un MAC per {ip}, ottenuto NotAvailable; output grezzo di arp -n:\n{arp_out}"
                );
            }
            other => panic!("valore inatteso per {ip}: {other:?}"),
        }

        // IP fuori sottorete (8.8.8.8 non e mai in una LAN privata): nessuna
        // voce ARP, quindi NotAvailable. Questo controllo vale su qualsiasi rete.
        let remote = ipv4([8, 8, 8, 8]);
        let value = MacFetcher.fetch(remote, &ctx).await;
        println!("MacFetcher su {remote}: {value:?}");
        assert_eq!(value, FetchValue::NotAvailable);
    }
}
