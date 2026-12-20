//! Indirizzo MAC dalla tabella ARP (solo macOS).
//!
//! Esegue `/usr/sbin/arp -n <ip>` come processo separato (nessuna shell,
//! argomenti separati, `kill_on_drop(true)`) e interpreta l'output con
//! funzioni pure. Ogni errore (sistema non macOS, IPv6, timeout, output
//! anomalo) produce `None`: il fetcher non va mai in panic.

use crate::{
    fetcher::{Fetcher, ScanContext},
    result::FetchValue,
};
use async_trait::async_trait;
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tracing::debug;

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

/// Indirizzo MAC dalla tabella ARP (solo macOS, solo IPv4).
pub struct MacFetcher;

#[async_trait]
impl Fetcher for MacFetcher {
    fn name(&self) -> &'static str {
        "mac"
    }

    /// Legge la tabella ARP con timeout `ctx.config.timeout_ms` e rispetto
    /// del CancellationToken: alla cancellazione (o su sistemi non macOS,
    /// IPv6, errore, timeout) ritorna `NotAvailable`.
    async fn fetch(&self, ip: IpAddr, ctx: &ScanContext) -> FetchValue {
        let timeout = Duration::from_millis(ctx.config.timeout_ms.max(1));
        let mac = tokio::select! {
            mac = lookup_mac(ip, timeout) => mac,
            _ = ctx.cancel.cancelled() => None,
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
    use std::net::Ipv6Addr;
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

    /// Test manuale (fuori dalla CI): richiede una LAN reale.
    /// Eseguire con:
    ///   RUSTSCAN_TEST_IP=<ip della tua LAN> cargo test -p rustscan-core -- --ignored --nocapture
    /// L'IP e letto dalla variabile d'ambiente RUSTSCAN_TEST_IP: se assente
    /// (o non e un IP valido) il test stampa un messaggio e termina senza
    /// fallire, cosi resta utilizzabile su qualsiasi rete.
    #[tokio::test]
    #[ignore]
    async fn fetch_ip_reale_della_lan() {
        // IP letto dall'ambiente: il test non dipende da una rete specifica.
        let Some(raw_ip) = std::env::var("RUSTSCAN_TEST_IP").ok() else {
            println!("RUSTSCAN_TEST_IP non impostata: test manuale saltato (impostalo su un IP della tua LAN)");
            return;
        };
        let Ok(ip) = raw_ip.trim().parse::<IpAddr>() else {
            println!("RUSTSCAN_TEST_IP non e un IP valido ({raw_ip:?}): test manuale saltato");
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
