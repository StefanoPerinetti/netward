//! Tabella ARP condivisa: segnale di "host presente" e sorgente del MAC
//! (T6.11a, T6.11c).
//!
//! Un host che risponde all'ARP e occupato anche se scarta ICMP e TCP
//! (PC Windows, TV, telefoni in standby). Il modulo legge la tabella ARP
//! di sistema e conserva solo le voci con indirizzo IPv4 completo e MAC
//! unicast valido (non broadcast, non multicast, non tutto zero).
//!
//! Le funzioni di parsing sono pure e non vanno mai in panic su input
//! malformato. `read_system_table` esegue `/usr/sbin/arp -an` su macOS e
//! `C:\Windows\System32\ARP.EXE -a` su Windows (percorso assoluto,
//! argomenti separati, nessuna shell, `kill_on_drop`, output massimo
//! 1 MiB, timeout) e legge `/proc/net/arp` su Linux; su altre piattaforme
//! ritorna `None`.
//!
//! Qui vive anche la cache condivisa (`arp_table_for`, `arp_table_from_file`)
//! usata dal `PingFetcher` (riconoscimento degli host presenti) e dal
//! `MacFetcher` (lettura del MAC).

use crate::fetcher::ScanContext;
use async_trait::async_trait;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

/// Numero massimo di byte letti dall'output di `arp` (1 MiB).
#[cfg(any(target_os = "macos", target_os = "windows"))]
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

    /// Interpreta l'output di `arp -a` (Windows). Una riga e valida se il
    /// primo token e un IPv4 e il secondo un MAC con separatore `-`
    /// (es. `192.168.1.1  aa-bb-cc-dd-ee-ff  dynamic`), interpretato con
    /// `parse_mac`. Le intestazioni (localizzate, non confrontate per
    /// testo) e le righe non riconosciute vengono ignorate. Vengono
    /// scartati i MAC broadcast, multicast o tutto zero. Se un IP compare
    /// piu volte (piu interfacce) vince l'ultima voce valida.
    pub fn parse_windows(output: &str) -> ArpTable {
        let mut table = ArpTable::default();
        for line in output.lines() {
            if let Some((ip, mac)) = parse_windows_line(line) {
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

/// Interpreta una riga di `arp -a` di Windows: il primo token deve essere
/// un IPv4 e il secondo un MAC (separatore `-`, gestito da `parse_mac`).
/// Le intestazioni (localizzate) e le righe malformate non producono un
/// IPv4 valido e vengono scartate. I MAC broadcast, multicast o tutto zero
/// non sono accettati.
fn parse_windows_line(line: &str) -> Option<(Ipv4Addr, [u8; 6])> {
    let mut fields = line.split_whitespace();
    let ip: Ipv4Addr = fields.next()?.parse().ok()?;
    let mac_token = fields.next()?;
    let mac = parse_mac(mac_token)?;
    if !valid_unicast_mac(mac) {
        return None;
    }
    Some((ip, mac))
}

/// Tempo concesso alla risposta ARP di arrivare dopo la sonda: prima di
/// leggere la tabella di sistema si attende che sia passato questo
/// intervallo dall'inizio del tentativo.
pub(crate) const ARP_SETTLE: Duration = Duration::from_millis(300);

/// Intervallo minimo tra due letture della tabella ARP di sistema: non si
/// rilegge piu spesso di questo.
const ARP_MIN_REFRESH: Duration = Duration::from_millis(250);

/// Timeout della lettura della tabella ARP di sistema.
const ARP_READ_TIMEOUT: Duration = Duration::from_secs(2);

/// Istantanea della tabella ARP: quando e stata letta e la tabella stessa.
struct Snapshot {
    taken_at: Instant,
    table: Arc<ArpTable>,
}

/// Tabella ARP condivisa tra tutti i PingFetcher del processo: letta dal
/// sistema al massimo ogni ARP_MIN_REFRESH (vedi T6.11b).
static ARP_CACHE: tokio::sync::Mutex<Option<Snapshot>> = tokio::sync::Mutex::const_new(None);

/// Cache separata del file indicato da `arp_file`: il file viene letto una
/// sola volta per processo e per percorso.
static ARP_FILE_CACHE: tokio::sync::Mutex<Option<(PathBuf, Arc<ArpTable>)>> =
    tokio::sync::Mutex::const_new(None);

/// Cache for the inline ARP text (`arp_text`, T8.4-bis): the text is
/// parsed once per `Arc<str>` identity. The cache holds the `Arc` itself,
/// so the address cannot be reused after the text is dropped.
static ARP_TEXT_CACHE: tokio::sync::Mutex<Option<(Arc<str>, Arc<ArpTable>)>> =
    tokio::sync::Mutex::const_new(None);

/// True se lo snapshot ARP preso in `taken_at` puo essere riutilizzato per
/// il tentativo iniziato in `probed_at`: e stato preso dopo la finestra di
/// assestamento (`taken_at >= probed_at + ARP_SETTLE`) oppure e stato
/// preso da poco (`now - taken_at < ARP_MIN_REFRESH`, per non rileggere la
/// tabella piu spesso). Funzione pura, testabile.
fn snapshot_is_reusable(taken_at: Instant, probed_at: Instant, now: Instant) -> bool {
    taken_at >= probed_at + ARP_SETTLE || now - taken_at < ARP_MIN_REFRESH
}

/// True se il contenuto di un file ARP e nel formato Linux
/// (`/proc/net/arp`): la prima riga non vuota inizia con "IP address".
/// Altrimenti si usa il formato BSD di `arp -an`. Funzione pura, testabile.
fn is_linux_arp_file(content: &str) -> bool {
    content
        .lines()
        .find(|line| !line.trim().is_empty())
        .is_some_and(|line| line.starts_with("IP address"))
}

/// Internal abstraction for reading the system ARP table. It lets the tests
/// inject a fake reader and verify the cache and cancellation logic without
/// touching the system (T8.4). The production implementation is
/// `SystemReader`, which calls `read_system_table`.
#[async_trait]
trait ArpTableReader: Send + Sync {
    /// One read of the system ARP table with the given timeout.
    async fn read(&self, timeout: Duration) -> Option<ArpTable>;
}

/// Real reader used in production: `read_system_table`.
struct SystemReader;

#[async_trait]
impl ArpTableReader for SystemReader {
    async fn read(&self, timeout: Duration) -> Option<ArpTable> {
        read_system_table(timeout).await
    }
}

/// Cache lookup and refresh after the settle window: reuses a fresh
/// snapshot when possible, otherwise reads the system table through
/// `reader` and stores the result. Both the lock wait and the read are
/// observed against `cancel`: on cancellation the function returns None
/// without storing any snapshot. The mutex guard is dropped, and thanks
/// to `kill_on_drop` in `run_command` a pending `arp` process is killed.
async fn arp_table_from_cache<R: ArpTableReader>(
    cache: &tokio::sync::Mutex<Option<Snapshot>>,
    reader: &R,
    probed_at: Instant,
    cancel: &CancellationToken,
) -> Option<Arc<ArpTable>> {
    let mut guard = tokio::select! {
        guard = cache.lock() => guard,
        _ = cancel.cancelled() => return None,
    };
    let now = Instant::now();
    if let Some(snapshot) = guard.as_ref() {
        if snapshot_is_reusable(snapshot.taken_at, probed_at, now) {
            return Some(Arc::clone(&snapshot.table));
        }
    }
    let table = tokio::select! {
        table = reader.read(ARP_READ_TIMEOUT) => table,
        _ = cancel.cancelled() => return None,
    };
    let table = Arc::new(table?);
    *guard = Some(Snapshot {
        taken_at: Instant::now(),
        table: Arc::clone(&table),
    });
    Some(table)
}

/// Tabella ARP da usare per il riconoscimento degli host: da `arp_file`
/// se indicato (letto una sola volta per percorso), altrimenti dalla
/// tabella di sistema, dopo aver atteso ARP_SETTLE dall'inizio del
/// tentativo per dare tempo alla risposta ARP di arrivare. Rispetta
/// ctx.cancel: alla cancellazione ritorna None. Ritorna None anche se la
/// lettura fallisce: tabella vuota o illeggibile = nessuna voce
/// riconosciuta, nessun errore (vedi macOS 27 senza Developer ID).
///
/// When `arp_text` is set (inline text read from stdin by the CLI,
/// T8.4-bis) it takes precedence over `arp_file` and is used without the
/// ARP_SETTLE wait, like `arp_file`: the data is already static.
pub(crate) async fn arp_table_for(probed_at: Instant, ctx: &ScanContext) -> Option<Arc<ArpTable>> {
    if let Some(text) = &ctx.config.arp_text {
        return arp_table_from_text(text).await;
    }
    if let Some(path) = &ctx.config.arp_file {
        return arp_table_from_file(path).await;
    }
    let deadline = tokio::time::Instant::from_std(probed_at + ARP_SETTLE);
    tokio::select! {
        _ = tokio::time::sleep_until(deadline) => {}
        _ = ctx.cancel.cancelled() => return None,
    }
    arp_table_from_cache(&ARP_CACHE, &SystemReader, probed_at, &ctx.cancel).await
}

/// Tabella ARP letta da un file (formato BSD `arp -an` o Linux
/// `/proc/net/arp`, riconosciuto da `is_linux_arp_file`). Il file viene
/// letto una sola volta per percorso; gli errori di lettura producono
/// None con un log debug (nessun panic).
pub(crate) async fn arp_table_from_file(path: &Path) -> Option<Arc<ArpTable>> {
    {
        let guard = ARP_FILE_CACHE.lock().await;
        if let Some((cached_path, table)) = guard.as_ref() {
            if cached_path == path {
                return Some(Arc::clone(table));
            }
        }
    }
    let content =
        match tokio::time::timeout(ARP_READ_TIMEOUT, tokio::fs::read_to_string(path)).await {
            Ok(Ok(content)) => content,
            Ok(Err(err)) => {
                tracing::debug!("lettura del file ARP {} fallita: {err}", path.display());
                return None;
            }
            Err(_) => {
                tracing::debug!("timeout durante la lettura del file ARP {}", path.display());
                return None;
            }
        };
    let table = if is_linux_arp_file(&content) {
        ArpTable::parse_linux(&content)
    } else {
        ArpTable::parse_bsd(&content)
    };
    let table = Arc::new(table);
    let mut guard = ARP_FILE_CACHE.lock().await;
    *guard = Some((path.to_path_buf(), Arc::clone(&table)));
    Some(table)
}

/// ARP table from inline text (same formats as `arp_table_from_file`:
/// BSD `arp -an` or Linux `/proc/net/arp`, recognized by
/// `is_linux_arp_file`). The text is parsed at most once per `Arc<str>`
/// identity (see `arp_table_from_text_in`).
pub(crate) async fn arp_table_from_text(text: &Arc<str>) -> Option<Arc<ArpTable>> {
    Some(arp_table_from_text_in(&ARP_TEXT_CACHE, text).await)
}

/// Cache lookup and parse for the inline ARP text: the cached table is
/// reused when the cached `Arc<str>` is the same object (`Arc::ptr_eq`),
/// so the whole text is never compared and it is parsed at most once per
/// `Arc`. The cache is a parameter so the tests can use a dedicated
/// instance (no state shared between tests).
async fn arp_table_from_text_in(
    cache: &tokio::sync::Mutex<Option<(Arc<str>, Arc<ArpTable>)>>,
    text: &Arc<str>,
) -> Arc<ArpTable> {
    {
        let guard = cache.lock().await;
        if let Some((cached, table)) = guard.as_ref() {
            if Arc::ptr_eq(cached, text) {
                return Arc::clone(table);
            }
        }
    }
    let table = if is_linux_arp_file(text) {
        ArpTable::parse_linux(text)
    } else {
        ArpTable::parse_bsd(text)
    };
    let table = Arc::new(table);
    let mut guard = cache.lock().await;
    *guard = Some((Arc::clone(text), Arc::clone(&table)));
    table
}

/// Percorso unico per un file temporaneo ARP nei test: i test non devono
/// condividersi la cache per percorso ne tra loro ne tra esecuzioni.
#[cfg(test)]
pub(crate) fn unique_arp_file(tag: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid = std::process::id();
    std::env::temp_dir().join(format!("netward-arp-{tag}-{pid}-{n}.arp"))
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
    match tokio::time::timeout(timeout, run_command("/usr/sbin/arp", &["-an"])).await {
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

/// Lettura specifica della piattaforma Windows: `ARP.EXE -a`.
#[cfg(target_os = "windows")]
async fn read_platform_table(timeout: Duration) -> Option<ArpTable> {
    use tracing::debug;
    match tokio::time::timeout(
        timeout,
        run_command(r"C:\Windows\System32\ARP.EXE", &["-a"]),
    )
    .await
    {
        Ok(Ok(output)) => Some(ArpTable::parse_windows(&output)),
        Ok(Err(err)) => {
            debug!("esecuzione di ARP.EXE -a fallita: {err}");
            None
        }
        Err(_) => {
            debug!("timeout di {timeout:?} scaduto durante arp -a");
            None
        }
    }
}

/// Flag di Windows per `creation_flags`: il processo figlio non apre una finestra di console.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Esegue un comando di sistema (percorso assoluto, argomenti separati,
/// nessuna shell, stdin null) e ne legge l'output fino a 1 MiB. Il
/// processo viene ucciso se il future viene scartato (`kill_on_drop`).
#[cfg(any(target_os = "macos", target_os = "windows"))]
async fn run_command(program: &str, args: &[&str]) -> std::io::Result<String> {
    use tokio::io::AsyncReadExt;
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        // Su Windows il processo figlio non deve aprire una finestra di console.
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn()?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("stdout del comando non disponibile"))?;
    let mut output = Vec::new();
    let mut chunk = [0u8; 4096];
    while output.len() < MAX_OUTPUT_BYTES {
        let max = std::cmp::min(chunk.len(), MAX_OUTPUT_BYTES - output.len());
        let read = stdout.read(&mut chunk[..max]).await?;
        if read == 0 {
            break; // EOF: il comando ha terminato la scrittura.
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
#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
async fn read_platform_table(_timeout: Duration) -> Option<ArpTable> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ScanConfig;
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

    // ---- parse_windows ----

    #[test]
    fn parse_windows_esempio_completo() {
        // Output di `arp -a` con due interfacce, voci dynamic/static,
        // broadcast, multicast, MAC tutto zero, intestazioni in inglese e
        // in italiano, riga vuota e IP duplicato su piu interfacce. MAC
        // inventati (primo ottetto pari = unicast).
        let output = "\
Interface: 192.168.1.5 --- 0x4
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
  192.168.1.2           02-aa-bb-cc-dd-01     static

  Indirizzo Internet    Indirizzo fisico      Tipo
  192.168.1.3           02-aa-bb-cc-dd-02     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     dynamic
  224.0.0.251           01-00-5e-00-00-fb     dynamic
  192.168.1.4           00-00-00-00-00-00     dynamic
  192.168.1.5           02-aa-bb-cc-dd-03     dynamic
  192.168.1.5           02-aa-bb-cc-dd-04     dynamic
";
        let table = ArpTable::parse_windows(output);
        // Valide: .1, .2 (static), .3 (dopo l'intestazione italiana),
        // .5 (l'ultima voce valida vince).
        assert_eq!(table.len(), 4);
        assert_eq!(
            table.mac(ip([192, 168, 1, 1])),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
        assert_eq!(
            table.mac(ip([192, 168, 1, 2])),
            Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01])
        );
        assert_eq!(
            table.mac(ip([192, 168, 1, 3])),
            Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02])
        );
        assert_eq!(
            table.mac(ip([192, 168, 1, 5])),
            Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x04])
        );
        // Scartate: broadcast, multicast, MAC tutto zero.
        assert!(!table.contains(ip([192, 168, 1, 255])));
        assert!(!table.contains(ip([224, 0, 0, 251])));
        assert!(!table.contains(ip([192, 168, 1, 4])));
    }

    #[test]
    fn parse_windows_mac_non_validi_scartati() {
        // Ottetti non esadecimali, piu di 6 ottetti, riga con IP ma senza
        // MAC, output vuoto.
        let output = "\
192.168.1.1           gg-bb-cc-dd-ee-ff     dynamic
192.168.1.2           02-aa-bb-cc-dd-01-02  dynamic
192.168.1.3           02-aa-bb-cc-dd-03     dynamic
";
        let table = ArpTable::parse_windows(output);
        // Solo .3 e valida (.1 ha un ottetto non esadecimale, .2 ha 7
        // ottetti).
        assert_eq!(table.len(), 1);
        assert!(table.contains(ip([192, 168, 1, 3])));
        assert!(ArpTable::parse_windows("").is_empty());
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

        /// parse_windows non va mai in panic su stringhe arbitrarie
        /// (righe di contenuto casuale, anche malformate).
        #[test]
        fn proptest_parse_windows_no_panic(lines in prop::collection::vec(".{0,40}", 0..12)) {
            let input = lines.join("\n");
            let windows = ArpTable::parse_windows(&input);
            prop_assert!(windows.len() <= input.lines().count());
        }
    }

    // ---- cache condivisa (spostata da ping.rs in T6.11c) ----

    /// snapshot_is_reusable: la regola delle due condizioni.
    #[test]
    fn snapshot_is_reusable_regola() {
        let probed_at = Instant::now();
        // Presa dopo la finestra di assestamento: riutilizzabile anche se
        // non e "recente" rispetto ad ARP_MIN_REFRESH.
        let taken_late = probed_at + ARP_SETTLE;
        assert!(snapshot_is_reusable(
            taken_late,
            probed_at,
            probed_at + Duration::from_secs(10)
        ));
        // Presa prima della finestra ma da poco (sotto ARP_MIN_REFRESH):
        // riutilizzabile per non rileggere la tabella.
        let taken_fresh = probed_at + Duration::from_millis(100);
        assert!(snapshot_is_reusable(
            taken_fresh,
            probed_at,
            probed_at + Duration::from_millis(200)
        ));
        // Presa prima della finestra e non piu recente di ARP_MIN_REFRESH:
        // non riutilizzabile.
        let taken_old = probed_at + Duration::from_millis(50);
        assert!(!snapshot_is_reusable(
            taken_old,
            probed_at,
            probed_at + Duration::from_millis(1000)
        ));
    }

    /// is_linux_arp_file riconosce il formato /proc/net/arp dalla prima
    /// riga non vuota: le righe vuote sono saltate, ma una riga di
    /// commento prima dell'intestazione rende il file formato BSD.
    #[test]
    fn is_linux_arp_file_riconosce_il_formato_linux() {
        assert!(is_linux_arp_file(
            "IP address       HW type     Flags       HW address            Mask     Device\n"
        ));
        assert!(is_linux_arp_file("\n\nIP address  HW type\n"));
        assert!(!is_linux_arp_file("# commento\nIP address  HW type\n"));
        assert!(!is_linux_arp_file("? (192.0.2.1) at 2:0:0:0:0:1 on en0\n"));
        assert!(!is_linux_arp_file(""));
    }

    // ---- arp_table_from_file ----

    /// arp_table_from_file legge un file in formato BSD e conserva le voci
    /// complete (MAC unicast validi).
    #[tokio::test]
    async fn arp_table_from_file_formato_bsd() {
        let path = unique_arp_file("bsd");
        std::fs::write(
            &path,
            "? (192.0.2.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n",
        )
        .expect("scrittura file ARP");
        let table = arp_table_from_file(&path).await.expect("tabella letta");
        assert!(table.contains(ip([192, 0, 2, 1])));
        assert_eq!(
            table.mac(ip([192, 0, 2, 1])),
            Some([0x02, 0, 0, 0, 0, 0x01])
        );
        let _ = std::fs::remove_file(&path);
    }

    /// arp_table_from_file riconosce il formato Linux dalla prima riga non
    /// vuota e interpreta le voci con Flags 0x2.
    #[tokio::test]
    async fn arp_table_from_file_formato_linux() {
        let path = unique_arp_file("linux");
        std::fs::write(
            &path,
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.0.2.1      0x1         0x2         02:aa:bb:cc:dd:01     *        eth0\n",
        )
        .expect("scrittura file ARP");
        let table = arp_table_from_file(&path).await.expect("tabella letta");
        assert!(table.contains(ip([192, 0, 2, 1])));
        let _ = std::fs::remove_file(&path);
    }

    /// Un file ARP mancante produce None senza panic.
    #[tokio::test]
    async fn arp_table_from_file_mancante_none() {
        let path = unique_arp_file("missing");
        let table = arp_table_from_file(&path).await;
        assert!(table.is_none());
    }

    // ---- inline ARP text (T8.4-bis) ----

    /// Context with an inline ARP text (`arp_text`) for the tests below.
    fn context_with_arp_text(arp_text: Option<Arc<str>>) -> ScanContext {
        ScanContext {
            config: ScanConfig {
                arp_text,
                ..ScanConfig::default()
            },
            cancel: CancellationToken::new(),
        }
    }

    /// The inline table recognizes a host with a complete entry: the table
    /// returned by `arp_table_for` contains the IP and its MAC. (The Alive
    /// mapping itself is covered by the arp_file_* tests in ping.rs, which
    /// go through the same `arp_table_for` entry point.)
    #[tokio::test]
    async fn arp_table_for_inline_text_complete_entry() {
        let text: Arc<str> = Arc::from("? (192.0.2.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n");
        let ctx = context_with_arp_text(Some(Arc::clone(&text)));
        let table = arp_table_for(Instant::now(), &ctx)
            .await
            .expect("inline table");
        assert!(table.contains(ip([192, 0, 2, 1])));
        assert_eq!(
            table.mac(ip([192, 0, 2, 1])),
            Some([0x02, 0, 0, 0, 0, 0x01])
        );
    }

    /// Inline table with an incomplete entry: the IP is not recognized
    /// (the table-level equivalent of Dead).
    #[tokio::test]
    async fn arp_table_for_inline_text_incomplete_entry_not_present() {
        let text: Arc<str> = Arc::from("? (192.0.2.2) at (incomplete) on en0 ifscope [ethernet]\n");
        let ctx = context_with_arp_text(Some(Arc::clone(&text)));
        let table = arp_table_for(Instant::now(), &ctx)
            .await
            .expect("inline table");
        assert!(!table.contains(ip([192, 0, 2, 2])));
    }

    /// The text is parsed once per `Arc` identity: the same `Arc` returns
    /// the same `Arc<ArpTable>` (the cache holds the `Arc`, so the address
    /// cannot be reused), while a different `Arc` with the same content is
    /// parsed again. A dedicated cache instance keeps the test free from
    /// the state shared with the other tests.
    #[tokio::test]
    async fn arp_text_cache_parses_once_per_arc() {
        let cache = tokio::sync::Mutex::new(None);
        let text: Arc<str> = Arc::from("? (192.0.2.3) at 2:0:0:0:0:3 on en0 ifscope [ethernet]\n");
        let first = arp_table_from_text_in(&cache, &text).await;
        let second = arp_table_from_text_in(&cache, &text).await;
        assert!(Arc::ptr_eq(&first, &second), "same Arc: same table");
        let other: Arc<str> = Arc::from("? (192.0.2.3) at 2:0:0:0:0:3 on en0 ifscope [ethernet]\n");
        let third = arp_table_from_text_in(&cache, &other).await;
        assert!(!Arc::ptr_eq(&first, &third), "different Arc: new table");
    }

    // ---- read_system_table ----

    #[tokio::test]
    async fn read_system_table_non_panic() {
        // Criterio di accettazione: ritorna entro il timeout senza panic.
        // Su macOS/Linux/Windows il contenuto dipende dal sistema (su macOS
        // 27 senza Developer ID la tabella puo essere vuota); su altre
        // piattaforme deve essere None.
        let result = read_system_table(Duration::from_secs(5)).await;
        if cfg!(target_os = "macos") || cfg!(target_os = "linux") || cfg!(target_os = "windows") {
            let _ = result; // Some (anche vuota) o None: nessun panic.
        } else {
            assert!(result.is_none(), "su altre piattaforme deve essere None");
        }
    }

    // ---- cache lookup with an injectable reader (T8.4) ----

    /// Fake reader that never completes: used when the read must stay in
    /// progress (or must never happen) without signalling anything.
    struct PendingReader;

    #[async_trait]
    impl ArpTableReader for PendingReader {
        async fn read(&self, _timeout: Duration) -> Option<ArpTable> {
            std::future::pending().await
        }
    }

    /// Fake reader that signals the start of the read on a oneshot channel
    /// and then never completes: keeps the system read in progress while
    /// the token is cancelled.
    struct HangingReader {
        started: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    }

    #[async_trait]
    impl ArpTableReader for HangingReader {
        async fn read(&self, _timeout: Duration) -> Option<ArpTable> {
            if let Some(sender) = self.started.lock().expect("mutex del test").take() {
                let _ = sender.send(());
            }
            std::future::pending().await
        }
    }

    /// Fake reader that returns a fixed table and counts the calls.
    struct FixedReader {
        counter: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl ArpTableReader for FixedReader {
        async fn read(&self, _timeout: Duration) -> Option<ArpTable> {
            self.counter
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some(ArpTable::parse_bsd(
                "? (192.0.2.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n",
            ))
        }
    }

    /// Cancellation while waiting for the cache lock: the call returns
    /// None without the test releasing the lock (T8.4). The 5 s timeout
    /// is only a safety net against a deadlock.
    #[tokio::test]
    async fn cancellation_while_waiting_for_the_lock() {
        let cache = Arc::new(tokio::sync::Mutex::new(None));
        let guard = cache.lock().await; // the test holds the lock
        let cancel = CancellationToken::new();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let task_cache = Arc::clone(&cache);
        let task_cancel = cancel.clone();
        let handle = tokio::spawn(async move {
            let _ = started_tx.send(());
            arp_table_from_cache(&task_cache, &PendingReader, Instant::now(), &task_cancel).await
        });
        // Wait until the task has started: with the current-thread test
        // runtime it then parks on the held lock before the test resumes.
        started_rx.await.expect("il task deve partire");
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("la chiamata non deve bloccarsi sul lock")
            .expect("il task non deve fallire");
        assert!(result.is_none());
        drop(guard);
    }

    /// Cancellation during the system read: the call returns None and no
    /// snapshot is stored (T8.4). The 5 s timeout is only a safety net.
    #[tokio::test]
    async fn cancellation_during_the_system_read() {
        let cache = Arc::new(tokio::sync::Mutex::new(None));
        let cancel = CancellationToken::new();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let reader = HangingReader {
            started: std::sync::Mutex::new(Some(started_tx)),
        };
        let task_cache = Arc::clone(&cache);
        let task_cancel = cancel.clone();
        let handle = tokio::spawn(async move {
            arp_table_from_cache(&task_cache, &reader, Instant::now(), &task_cancel).await
        });
        // Wait until the reader is actually running, then cancel.
        started_rx.await.expect("il lettore deve essere chiamato");
        cancel.cancel();
        let result = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("la chiamata non deve bloccarsi sulla lettura")
            .expect("il task non deve fallire");
        assert!(result.is_none());
        let stored = cache.lock().await;
        assert!(stored.is_none(), "nessuno snapshot deve essere salvato");
    }

    /// A fresh snapshot in the cache is reused without reading (T8.4).
    #[tokio::test]
    async fn fresh_snapshot_is_reused_without_reading() {
        let cache = tokio::sync::Mutex::new(Some(Snapshot {
            taken_at: Instant::now(),
            table: Arc::new(ArpTable::default()),
        }));
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reader = FixedReader {
            counter: Arc::clone(&counter),
        };
        let result =
            arp_table_from_cache(&cache, &reader, Instant::now(), &CancellationToken::new()).await;
        assert!(result.is_some());
        assert_eq!(
            counter.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "lo snapshot fresco non deve causare una lettura"
        );
    }

    /// A successful read stores a snapshot in the cache (T8.4).
    #[tokio::test]
    async fn successful_read_stores_a_snapshot() {
        let cache = tokio::sync::Mutex::new(None);
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reader = FixedReader {
            counter: Arc::clone(&counter),
        };
        let result =
            arp_table_from_cache(&cache, &reader, Instant::now(), &CancellationToken::new()).await;
        let table = result.expect("la lettura deve riuscire");
        assert!(table.contains(ip([192, 0, 2, 1])));
        assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), 1);
        let stored = cache.lock().await;
        let snapshot = stored.as_ref().expect("uno snapshot deve essere salvato");
        assert!(snapshot.table.contains(ip([192, 0, 2, 1])));
    }
}
