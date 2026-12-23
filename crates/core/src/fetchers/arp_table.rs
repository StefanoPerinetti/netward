//! Tabella ARP come segnale di "host presente" (T6.11a).
//!
//! Un host che risponde all'ARP e occupato anche se scarta ICMP e TCP
//! (PC Windows, TV, telefoni in standby). Il modulo legge la tabella ARP
//! di sistema e conserva solo le voci con indirizzo IPv4 completo e MAC
//! unicast valido (non broadcast, non multicast, non tutto zero).
//!
//! Le funzioni di parsing sono pure e non vanno mai in panic su input
//! malformato. `read_system_table` esegue `/usr/sbin/arp -an` su macOS
//! (percorso assoluto, argomenti separati, nessuna shell, `kill_on_drop`,
//! output massimo 1 MiB, timeout) e legge `/proc/net/arp` su Linux;
//! su altre piattaforme ritorna `None`.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

/// Numero massimo di byte letti dall'output di `arp` (1 MiB).
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;

/// Tabella ARP: indirizzi IPv4 con voce completa, mappati al MAC.
#[derive(Debug, Default)]
pub struct ArpTable {
    entries: HashMap<Ipv4Addr, [u8; 6]>,
}

impl ArpTable {
    /// Interpreta l'output di `arp -an` (macOS/BSD). Righe valide del tipo
    /// `? (192.168.1.1) at 60:a6:c5:76:e3:87 on en0 ifscope [ethernet]`.
    /// Gli ottetti del MAC possono avere una o due cifre esadecimali e il
    /// separatore puo essere `:` o `-`. Vengono scartate: `(incomplete)`,
    /// MAC broadcast, multicast o tutto zero, indirizzi non IPv4, righe
    /// malformate o senza `at`. Se un IP compare piu volte vince l'ultima
    /// voce valida.
    pub fn parse_bsd(output: &str) -> ArpTable {
        let mut table = ArpTable::default();
        for line in output.lines() {
            if let Some((ip, mac)) = parse_bsd_line(line) {
                table.entries.insert(ip, mac);
            }
        }
        table
    }

    /// Interpreta il contenuto di `/proc/net/arp` (Linux). Salta la riga
    /// di intestazione (non e un IP valido); per ogni riga con colonne
    /// IP, HW type, Flags, HW address, Mask, Device accetta solo le voci
    /// con bit 0x2 dei Flags (voce completa) e lo stesso MAC valido del
    /// parsing BSD. Se un IP compare piu volte vince l'ultima voce valida.
    pub fn parse_linux(content: &str) -> ArpTable {
        let mut table = ArpTable::default();
        for line in content.lines() {
            if let Some((ip, mac)) = parse_linux_line(line) {
                table.entries.insert(ip, mac);
            }
        }
        table
    }

    /// True se la tabella ha una voce completa per `ip`.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        self.entries.contains_key(&ip)
    }

    /// MAC a 6 byte della voce completa di `ip`, oppure `None`.
    pub fn mac(&self, ip: Ipv4Addr) -> Option<[u8; 6]> {
        self.entries.get(&ip).copied()
    }

    /// Numero di voci complete nella tabella.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True se la tabella non ha voci.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Interpreta un MAC con 1-2 cifre esadecimali per ottetto, separati da
/// `:` o `-` (es. `60:a6:c5:76:e3:87`, `24:77:3:65:85:e4`). Qualsiasi
/// altro formato produce `None`.
fn parse_mac(raw: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut count = 0;
    for part in raw.split([':', '-']) {
        if count == 6
            || part.is_empty()
            || part.len() > 2
            || !part.chars().all(|c| c.is_ascii_hexdigit())
        {
            return None;
        }
        mac[count] = u8::from_str_radix(part, 16).ok()?;
        count += 1;
    }
    if count != 6 {
        return None;
    }
    Some(mac)
}

/// True se il MAC e utilizzabile come voce di host: non tutto zero,
/// non broadcast (`ff:ff:ff:ff:ff:ff`) e non multicast (bit meno
/// significativo del primo ottetto a 1, es. `01:00:5e:00:00:fb`).
fn valid_unicast_mac(mac: [u8; 6]) -> bool {
    mac != [0x00; 6] && mac != [0xff; 6] && (mac[0] & 0x01) == 0
}

/// Interpreta una riga di `arp -an`: cerca il token `(ip)` e il MAC che
/// segue la parola `at`. Ritorna `None` se manca l'IP, manca `at`, il MAC
/// non e valido o non e un unicast.
fn parse_bsd_line(line: &str) -> Option<(Ipv4Addr, [u8; 6])> {
    let mut ip: Option<Ipv4Addr> = None;
    let mut mac: Option<[u8; 6]> = None;
    let mut previous_was_at = false;
    for token in line.split_whitespace() {
        if previous_was_at {
            mac = parse_mac(token);
            previous_was_at = false;
            continue;
        }
        previous_was_at = token == "at";
        if let Some(inner) = token.strip_prefix('(').and_then(|t| t.strip_suffix(')')) {
            if let Ok(addr) = inner.parse::<Ipv4Addr>() {
                ip = Some(addr);
            }
        }
    }
    let ip = ip?;
    let mac = mac?;
    if !valid_unicast_mac(mac) {
        return None;
    }
    Some((ip, mac))
}

/// Interpreta una riga di `/proc/net/arp`: colonne IP, HW type, Flags,
/// HW address, Mask, Device. Accetta solo Flags con bit 0x2 (voce
/// completa) e un MAC unicast valido. La riga di intestazione viene
/// scartata perche "IP address" non e un IPv4.
fn parse_linux_line(line: &str) -> Option<(Ipv4Addr, [u8; 6])> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 6 {
        return None;
    }
    let ip: Ipv4Addr = fields[0].parse().ok()?;
    // I Flags in /proc/net/arp sono esadecimali con prefisso "0x"
    // (es. "0x2"); ne parse ne from_str_radix accettano il prefisso.
    let flags_text = fields[2]
        .strip_prefix("0x")
        .or_else(|| fields[2].strip_prefix("0X"))
        .unwrap_or(fields[2]);
    let flags: u32 = u32::from_str_radix(flags_text, 16).ok()?;
    if (flags & 0x2) == 0 {
        return None;
    }
    let mac = parse_mac(fields[3])?;
    if !valid_unicast_mac(mac) {
        return None;
    }
    Some((ip, mac))
}

/// Legge la tabella ARP di sistema con il timeout indicato.
///
/// Ritorna `None` in caso di errore o timeout, oppure su piattaforme
/// diverse da macOS e Linux; `Some(tabella vuota)` se la lettura riesce
/// ma non ci sono voci valide. Non va mai in panic.
pub async fn read_system_table(timeout: Duration) -> Option<ArpTable> {
    read_platform_table(timeout).await
}

/// Lettura specifica della piattaforma macOS: `/usr/sbin/arp -an`.
#[cfg(target_os = "macos")]
async fn read_platform_table(timeout: Duration) -> Option<ArpTable> {
    use tracing::debug;
    match tokio::time::timeout(timeout, run_arp_an()).await {
        Ok(Ok(output)) => Some(ArpTable::parse_bsd(&output)),
        Ok(Err(err)) => {
            debug!("esecuzione di /usr/sbin/arp -an fallita: {err}");
            None
        }
        Err(_) => {
            debug!("timeout di {timeout:?} scaduto durante arp -an");
            None
        }
    }
}

/// Esegue `/usr/sbin/arp -an` (percorso assoluto, argomenti separati,
/// nessuna shell, stdin null) e ne legge l'output fino a 1 MiB. Il
/// processo viene ucciso se il future viene scartato (`kill_on_drop`).
#[cfg(target_os = "macos")]
async fn run_arp_an() -> std::io::Result<String> {
    use tokio::io::AsyncReadExt;
    let mut child = tokio::process::Command::new("/usr/sbin/arp")
        .arg("-an")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("stdout di arp non disponibile"))?;
    let mut output = Vec::new();
    let mut chunk = [0u8; 4096];
    while output.len() < MAX_OUTPUT_BYTES {
        let max = std::cmp::min(chunk.len(), MAX_OUTPUT_BYTES - output.len());
        let read = stdout.read(&mut chunk[..max]).await?;
        if read == 0 {
            break; // EOF: arp ha terminato la scrittura.
        }
        output.extend_from_slice(&chunk[..read]);
    }
    let _ = child.wait().await; // raccoglie il processo; lo stato non conta
    Ok(String::from_utf8_lossy(&output).into_owned())
}

/// Lettura specifica della piattaforma Linux: `/proc/net/arp` con tokio::fs.
#[cfg(target_os = "linux")]
async fn read_platform_table(timeout: Duration) -> Option<ArpTable> {
    match tokio::time::timeout(timeout, tokio::fs::read_to_string("/proc/net/arp")).await {
        Ok(Ok(content)) => Some(ArpTable::parse_linux(&content)),
        Ok(Err(err)) => {
            tracing::debug!("lettura di /proc/net/arp fallita: {err}");
            None
        }
        Err(_) => {
            tracing::debug!("timeout di {timeout:?} scaduto durante la lettura di /proc/net/arp");
            None
        }
    }
}

/// Piattaforme non supportate: nessuna tabella disponibile.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
async fn read_platform_table(_timeout: Duration) -> Option<ArpTable> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn ip(octets: [u8; 4]) -> Ipv4Addr {
        Ipv4Addr::from(octets)
    }

    // ---- parse_bsd ----

    #[test]
    fn parse_bsd_esempio_completo() {
        // MAC inventati (primo ottetto pari = unicast). Copre: voci
        // complete, ottetti a una cifra, separatore '-', `(incomplete)`,
        // MAC broadcast su IP .255, multicast 224.0.0.251, riga
        // "permanent", riga malformata, MAC tutto zero, IP duplicato.
        let output = "\
? (192.168.1.1) at 02:aa:bb:cc:dd:01 on en0 ifscope [ethernet]
? (192.168.1.2) at 24:77:3:65:85:e4 on en0 ifscope [ethernet]
? (192.168.1.3) at (incomplete) on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
? (192.168.1.10) at 0a-bb-0c-dd-ee-0f on en0 ifscope permanent [ethernet]
this is not a valid arp line
? (192.168.1.4) at 00:00:00:00:00:00 on en0 ifscope [ethernet]
? (192.168.1.5) at 02:aa:bb:cc:dd:02 on en0 ifscope [ethernet]
? (192.168.1.5) at 02:aa:bb:cc:dd:03 on en0 ifscope [ethernet]
";
        let table = ArpTable::parse_bsd(output);
        // Valide: .1, .2 (ottetti a una cifra), .10 (trattini + permanent),
        // .5 (l'ultima voce valida vince).
        assert_eq!(table.len(), 4);
        assert!(table.contains(ip([192, 168, 1, 1])));
        assert_eq!(
            table.mac(ip([192, 168, 1, 2])),
            Some([0x24, 0x77, 0x03, 0x65, 0x85, 0xe4])
        );
        assert_eq!(
            table.mac(ip([192, 168, 1, 10])),
            Some([0x0a, 0xbb, 0x0c, 0xdd, 0xee, 0x0f])
        );
        assert_eq!(
            table.mac(ip([192, 168, 1, 5])),
            Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x03])
        );
        // Scartate: incomplete, MAC broadcast, multicast, riga malformata,
        // MAC tutto zero.
        assert!(!table.contains(ip([192, 168, 1, 3])));
        assert!(!table.contains(ip([192, 168, 1, 255])));
        assert!(!table.contains(ip([224, 0, 0, 251])));
        assert!(!table.contains(ip([192, 168, 1, 4])));
    }

    #[test]
    fn parse_bsd_mac_non_validi_scartati() {
        // Ottetti non esadecimali, piu di 6 ottetti, ottetti di 3 cifre,
        // riga senza "at", IP non IPv4 (IPv6 tra parentesi).
        let output = "\
? (192.168.1.1) at gg:aa:bb:cc:dd:01 on en0 ifscope [ethernet]
? (192.168.1.2) at 02:aa:bb:cc:dd:01:02 on en0 ifscope [ethernet]
? (192.168.1.3) at 002:aa:bb:cc:dd:01 on en0 ifscope [ethernet]
? (192.168.1.4) 02:aa:bb:cc:dd:01 on en0 ifscope [ethernet]
? (fe80::1) at 02:aa:bb:cc:dd:01 on en0 ifscope [ethernet]
";
        let table = ArpTable::parse_bsd(output);
        assert!(table.is_empty());
    }

    // ---- parse_linux ----

    #[test]
    fn parse_linux_intestazione_e_flags() {
        let content = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         02:aa:bb:cc:dd:01     *        eth0
192.168.1.2      0x1         0x0         02:aa:bb:cc:dd:02     *        eth0
192.168.1.3      0x1         0x2         00:00:00:00:00:00     *        eth0
192.168.1.4      0x1         0x2         02:aa:bb:cc:dd:03     *        eth0
";
        let table = ArpTable::parse_linux(content);
        // Valide: .1 e .4 (Flags 0x2, MAC unicast). Scartate: intestazione,
        // .2 (Flags 0x0), .3 (MAC tutto zero).
        assert_eq!(table.len(), 2);
        assert!(table.contains(ip([192, 168, 1, 1])));
        assert!(!table.contains(ip([192, 168, 1, 2])));
        assert!(!table.contains(ip([192, 168, 1, 3])));
        assert!(table.contains(ip([192, 168, 1, 4])));
        assert_eq!(
            table.mac(ip([192, 168, 1, 4])),
            Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x03])
        );
    }

    // ---- tabella vuota ----

    #[test]
    fn tabella_vuota_e_stringa_vuota() {
        let empty = ArpTable::default();
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert!(!empty.contains(ip([192, 168, 1, 1])));
        assert_eq!(empty.mac(ip([192, 168, 1, 1])), None);
        assert!(ArpTable::parse_bsd("").is_empty());
        assert!(ArpTable::parse_linux("").is_empty());
    }

    // ---- proptest: nessun panic su input arbitrario ----

    proptest! {
        /// parse_bsd e parse_linux non vanno mai in panic su stringhe
        /// arbitrarie (righe di contenuto casuale, anche malformate).
        #[test]
        fn proptest_parsing_no_panic(lines in prop::collection::vec(".{0,40}", 0..12)) {
            let input = lines.join("\n");
            let bsd = ArpTable::parse_bsd(&input);
            let linux = ArpTable::parse_linux(&input);
            prop_assert!(bsd.len() <= input.lines().count());
            prop_assert!(linux.len() <= input.lines().count());
        }
    }

    // ---- read_system_table ----

    #[tokio::test]
    async fn read_system_table_non_panic() {
        // Criterio di accettazione: ritorna entro il timeout senza panic.
        // Su macOS/Linux il contenuto dipende dal sistema (su macOS 27
        // senza Developer ID la tabella puo essere vuota); su altre
        // piattaforme deve essere None.
        let result = read_system_table(Duration::from_secs(5)).await;
        if cfg!(target_os = "macos") || cfg!(target_os = "linux") {
            let _ = result; // Some (anche vuota) o None: nessun panic.
        } else {
            assert!(result.is_none(), "su altre piattaforme deve essere None");
        }
    }
}
