//! Banner dei servizi e dei web server (solo HTTP, niente TLS).
//!
//! Per ogni porta configurata (esclusa la 443) il fetcher si connette via
//! TCP: sulle porte HTTP note invia una richiesta `HEAD / HTTP/1.0` e
//! interpreta la risposta; sulle altre attende che il servizio parli per
//! primo (SSH, FTP, SMTP). La lettura termina appena i dati utili sono
//! completi (fine degli header HTTP o prima riga), alla scadenza del timeout
//! o alla EOF: un server che non chiude la connessione non fa attendere piu
//! del necessario. I dati grezzi dalla rete sono non fidati: lunghezza
//! limitata, prima riga, senza caratteri di controllo.
//! Il fetcher non va mai in panic: senza banner ritorna `NotAvailable`.

use crate::{
    fetcher::{Fetcher, ScanContext},
    fetchers::port_cache::{PortCache, PortScan},
    result::FetchValue,
};
use async_trait::async_trait;
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Semaphore,
};
use tokio_util::sync::CancellationToken;
use tracing::debug;

/// Porta HTTPS: saltata sempre (niente TLS in questo fetcher).
const HTTPS_PORT: u16 = 443;
/// Porte trattate come HTTP (richiesta HEAD).
const HTTP_PORTS: [u16; 5] = [80, 8000, 8008, 8080, 8888];
/// Connessioni TCP simultanee per singolo host.
const MAX_PARALLEL: usize = 8;
/// Lettura massima della risposta HTTP, in byte.
const HTTP_READ_LIMIT: usize = 2048;
/// Lettura massima del banner passivo, in byte.
const BANNER_READ_LIMIT: usize = 512;
/// Lunghezza massima del banner passivo, in caratteri.
const BANNER_MAX_CHARS: usize = 80;
/// Lunghezza massima del valore dell'header Server, in caratteri.
const SERVER_MAX_CHARS: usize = 60;

/// Pulisce un banner grezzo ricevuto dalla rete: UTF-8 lossy, solo la prima
/// riga, senza caratteri di controllo, trim, troncato a `max_chars`
/// caratteri (con "..." aggiunto quando il testo e piu lungo).
pub fn sanitize_banner(raw: &[u8], max_chars: usize) -> String {
    let text = String::from_utf8_lossy(raw);
    let first_line = text.split('\n').next().unwrap_or("");
    let cleaned: String = first_line.chars().filter(|c| !c.is_control()).collect();
    let cleaned = cleaned.trim();
    if cleaned.chars().count() > max_chars {
        let truncated: String = cleaned.chars().take(max_chars).collect();
        format!("{truncated}...")
    } else {
        cleaned.to_string()
    }
}

/// Informazione utile estratta da una risposta HTTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpInfo {
    /// Codice di stato (es. 200, 404).
    pub status: u16,
    /// Valore dell'header `Server`, se presente (gia sanitizzato, max 60
    /// caratteri).
    pub server: Option<String>,
}

/// Interpreta una risposta HTTP grezza: legge la riga di stato
/// "HTTP/1.x <codice> ..." e l'header `Server` (nome senza distinguere
/// maiuscole/minuscole). `None` se la risposta non e HTTP o il codice non e
/// valido. Il valore di `Server` passa da `sanitize_banner` (max 60).
pub fn parse_http_response(raw: &[u8]) -> Option<HttpInfo> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split('\n');
    let status_line = lines.next()?.trim_end_matches('\r');
    let status = parse_status_line(status_line)?;
    let mut server = None;
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break; // riga vuota: fine degli header
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("server") {
            let value = sanitize_banner(value.as_bytes(), SERVER_MAX_CHARS);
            if !value.is_empty() {
                server = Some(value);
            }
            break; // primo header Server vince
        }
    }
    Some(HttpInfo { status, server })
}

/// Estrae il codice di stato dalla riga "HTTP/1.x <codice> ...": il codice
/// deve essere di 3 cifre. `None` se la riga non e una riga di stato HTTP.
fn parse_status_line(line: &str) -> Option<u16> {
    let mut parts = line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    let code = parts.next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse().ok()
}

/// Compone il testo finale del fetcher: "22: SSH-2.0-OpenSSH_9.6 |
/// 80: nginx/1.24 (HTTP 200)". Lista vuota -> stringa vuota.
pub fn format_banners(items: &[(u16, String)]) -> String {
    items
        .iter()
        .map(|(port, text)| format!("{port}: {text}"))
        .collect::<Vec<_>>()
        .join(" | ")
}

/// Porte su cui cercare banner: escluse la 443 (niente TLS), ordinate e
/// senza duplicati.
fn banner_ports(ports: &[u16]) -> Vec<u16> {
    let mut filtered: Vec<u16> = ports.iter().copied().filter(|p| *p != HTTPS_PORT).collect();
    filtered.sort_unstable();
    filtered.dedup();
    filtered
}

/// Richiesta HTTP inviata sulle porte note: HEAD con terminatori CRLF e
/// riga vuota finale. L'IP in header Host e tra parentesi per IPv6.
fn http_request(ip: IpAddr) -> String {
    let host = if ip.is_ipv6() {
        format!("[{ip}]")
    } else {
        ip.to_string()
    };
    format!(
        "HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: rustscan-ip\r\nConnection: close\r\n\r\n"
    )
}

/// Modo di lettura: dove puo terminare la lettura limitata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadMode {
    /// Risposta HTTP: termina alla fine degli header (CRLF CRLF) o al limite.
    HttpHeaders,
    /// Banner passivo: termina alla prima riga (LF) o al limite.
    FirstLine,
}

/// True quando la lettura puo terminare: per `HttpHeaders` quando il buffer
/// contiene la sequenza CRLF CRLF (fine header) o ha raggiunto il limite di
/// 2 KB; per `FirstLine` quando contiene un LF o ha raggiunto il limite di
/// 512 byte. Funzione pura, senza I/O.
fn read_is_complete(buf: &[u8], mode: ReadMode) -> bool {
    match mode {
        ReadMode::HttpHeaders => {
            buf.len() >= HTTP_READ_LIMIT || buf.windows(4).any(|w| w == b"\r\n\r\n")
        }
        ReadMode::FirstLine => buf.len() >= BANNER_READ_LIMIT || buf.contains(&b'\n'),
    }
}

/// Legge fino a `limit` byte dal stream, terminando appena `read_is_complete`
/// e true, alla EOF, a un errore o alla scadenza del timeout. Alla scadenza
/// del timeout restituisce i byte gia ricevuti (i servizi che inviano il
/// banner e poi tengono la connessione aperta, come SMTP, non devono perdere
/// il dato attendendo la chiusura). `None` se non e arrivato nulla o se il
/// token e cancellato.
async fn read_limited(
    stream: &mut TcpStream,
    limit: usize,
    mode: ReadMode,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Option<Vec<u8>> {
    let mut buffer = vec![0u8; limit];
    let mut total = 0usize;
    let read_all = async {
        while total < limit && !read_is_complete(&buffer[..total], mode) {
            match stream.read(&mut buffer[total..]).await {
                Ok(0) => break, // EOF
                Ok(n) => total += n,
                Err(_) => break,
            }
        }
    };
    let _ = tokio::select! {
        result = tokio::time::timeout(timeout, read_all) => result,
        _ = cancel.cancelled() => return None,
    };
    buffer.truncate(total);
    if buffer.is_empty() {
        None
    } else {
        Some(buffer)
    }
}

/// Percorso HTTP: invia la richiesta HEAD, legge la risposta (max 2 KB) e la
/// interpreta. Testo "<server> (HTTP <codice>)" oppure "HTTP <codice>" se
/// manca l'header Server. `None` se la scrittura, la lettura o il parsing
/// falliscono.
async fn http_banner(
    ip: IpAddr,
    port: u16,
    mut stream: TcpStream,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Option<(u16, String)> {
    let request = http_request(ip);
    let write = tokio::select! {
        result = stream.write_all(request.as_bytes()) => result,
        _ = cancel.cancelled() => return None,
    };
    if write.is_err() {
        return None;
    }
    let raw = read_limited(
        &mut stream,
        HTTP_READ_LIMIT,
        ReadMode::HttpHeaders,
        timeout,
        cancel,
    )
    .await?;
    let info = parse_http_response(&raw)?;
    let text = match &info.server {
        Some(server) => format!("{server} (HTTP {})", info.status),
        None => format!("HTTP {}", info.status),
    };
    Some((port, text))
}

/// Percorso passivo (SSH, FTP, SMTP e simili): non invia nulla, attende fino
/// al timeout che il servizio parli per primo e pulisce il banner (max 80
/// caratteri). `None` se non arriva nessun dato utile.
async fn passive_banner(
    mut stream: TcpStream,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Option<String> {
    let raw = read_limited(
        &mut stream,
        BANNER_READ_LIMIT,
        ReadMode::FirstLine,
        timeout,
        cancel,
    )
    .await?;
    let text = sanitize_banner(&raw, BANNER_MAX_CHARS);
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Una singola porta: connect con timeout, poi percorso HTTP o passivo in
/// base alla porta. `None` se la connect fallisce o non c'e un banner.
async fn grab_banner(
    ip: IpAddr,
    port: u16,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Option<(u16, String)> {
    let stream = tokio::select! {
        result = tokio::time::timeout(timeout, TcpStream::connect((ip, port))) => {
            match result {
                Ok(Ok(stream)) => stream,
                _ => return None,
            }
        }
        _ = cancel.cancelled() => return None,
    };
    if HTTP_PORTS.contains(&port) {
        http_banner(ip, port, stream, timeout, cancel).await
    } else {
        passive_banner(stream, timeout, cancel)
            .await
            .map(|text| (port, text))
    }
}

/// Come `grab_banner` ma con al massimo MAX_PARALLEL connessioni in volo
/// (semaphore) e interruzione immediata alla cancellazione.
async fn probe_banner(
    semaphore: Arc<Semaphore>,
    ip: IpAddr,
    port: u16,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Option<(u16, String)> {
    let Ok(permit) = semaphore.acquire_owned().await else {
        return None; // semaphore chiuso: non accade in questo modulo
    };
    let _permit = permit;
    tokio::select! {
        result = grab_banner(ip, port, timeout, cancel) => result,
        _ = cancel.cancelled() => None,
    }
}

/// Banner dei servizi e dei web server (solo HTTP, niente TLS). Con una
/// cache condivisa sondata solo le porte gia note dalla scansione ports.
pub struct BannerFetcher {
    cache: Option<Arc<PortCache>>,
}

impl BannerFetcher {
    /// Crea un fetcher senza cache: comportamento identico a prima (sonda
    /// tutte le porte configurate).
    pub fn new() -> Self {
        Self { cache: None }
    }

    /// Crea un fetcher che legge (e consuma) le scansioni porte da
    /// `cache`, condivisa via Arc con il fetcher ports.
    pub fn with_cache(cache: Arc<PortCache>) -> Self {
        Self { cache: Some(cache) }
    }

    /// Cache condivisa, solo per i test: consente di verificare con
    /// `Arc::ptr_eq` che ports e banner usano la stessa istanza.
    #[cfg(test)]
    pub(crate) fn cache_for_test(&self) -> Option<&Arc<PortCache>> {
        self.cache.as_ref()
    }

    /// Decide le porte da sondata per `ip` in base alla cache condivisa.
    /// Senza cache sondata tutte le porte configurate; con cache consuma la
    /// voce: se c'e un esito `Open` sondata solo quell'intersezione con le
    /// porte configurate (esclusa la 443), se `Failed` o nessuna porta
    /// utilizzabile non apre connessioni (`Skip`).
    fn probe_plan(&self, ip: IpAddr, config_ports: &[u16]) -> ProbePlan {
        let Some(cache) = &self.cache else {
            return ProbePlan::Ports(banner_ports(config_ports));
        };
        match cache.take(ip) {
            Some(PortScan::Open(open)) => {
                let allowed = banner_ports(config_ports);
                let filtered: Vec<u16> = open
                    .iter()
                    .copied()
                    .filter(|p| allowed.contains(p))
                    .collect();
                if filtered.is_empty() {
                    ProbePlan::Skip
                } else {
                    ProbePlan::Ports(filtered)
                }
            }
            Some(PortScan::Failed) => ProbePlan::Skip,
            None => ProbePlan::Ports(banner_ports(config_ports)),
        }
    }
}

impl Default for BannerFetcher {
    fn default() -> Self {
        Self::new()
    }
}

/// Porte da sondata dal fetcher banner, in base alla cache condivisa.
enum ProbePlan {
    /// Sondata queste porte (gia ordinate, senza duplicati, 443 esclusa).
    Ports(Vec<u16>),
    /// Nessuna connessione: la cache ha un esito non utilizzabile.
    Skip,
}

#[async_trait]
impl Fetcher for BannerFetcher {
    fn name(&self) -> &'static str {
        "banner"
    }

    /// Per ogni porta da sondata (esclusa la 443, al massimo MAX_PARALLEL
    /// alla volta) raccoglie il banner del servizio. Rispetta `timeout_ms` e
    /// il CancellationToken. Nessun banner raccolto -> `NotAvailable`;
    /// altrimenti `Text` con `format_banners`. Non va mai in panic.
    async fn fetch(&self, ip: IpAddr, ctx: &ScanContext) -> FetchValue {
        let timeout = Duration::from_millis(ctx.config.timeout_ms.max(1));
        let ports = match self.probe_plan(ip, &ctx.config.ports) {
            ProbePlan::Ports(ports) => ports,
            ProbePlan::Skip => {
                debug!(%ip, "banner saltato: cache senza porte utilizzabili");
                return FetchValue::NotAvailable;
            }
        };
        let semaphore = Arc::new(Semaphore::new(MAX_PARALLEL));
        let mut tasks = Vec::with_capacity(ports.len());
        for port in ports {
            if ctx.cancel.is_cancelled() {
                break; // Cancellata: non lanciamo altre prove.
            }
            let semaphore = Arc::clone(&semaphore);
            let cancel = ctx.cancel.clone();
            tasks.push(tokio::spawn(async move {
                probe_banner(semaphore, ip, port, timeout, &cancel).await
            }));
        }
        let mut banners = Vec::new();
        for task in tasks {
            if let Ok(Some(item)) = task.await {
                banners.push(item);
            }
        }
        banners.sort_unstable_by_key(|(port, _)| *port);
        debug!(%ip, banners = banners.len(), "banner raccolti");
        if banners.is_empty() {
            FetchValue::NotAvailable
        } else {
            FetchValue::Text(format_banners(&banners))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ScanConfig;
    use crate::result::FetchValue;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_util::sync::CancellationToken;

    fn context(timeout_ms: u64, ports: Vec<u16>) -> ScanContext {
        ScanContext {
            config: ScanConfig {
                timeout_ms,
                ports,
                ..ScanConfig::default()
            },
            cancel: CancellationToken::new(),
        }
    }

    fn ipv4(octets: [u8; 4]) -> IpAddr {
        IpAddr::from(octets)
    }

    /// Listener su 127.0.0.1 con porta effimera.
    async fn open_listener() -> (TcpListener, u16) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind di test");
        let port = listener.local_addr().expect("local_addr").port();
        (listener, port)
    }

    /// Finto server SSH: all'accept invia il banner e chiude la connessione.
    async fn fake_ssh_server(listener: TcpListener, banner: &'static str) {
        if let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.write_all(banner.as_bytes()).await;
            drop(stream); // chiusura: il lettore vede EOF
        }
    }

    /// Finto server HTTP: legge la richiesta, risponde con `Server: testd`
    /// e chiude.
    async fn fake_http_server(listener: TcpListener) {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer).await;
            let response = "HTTP/1.1 200 OK\r\nServer: testd\r\nContent-Length: 0\r\n\r\n";
            let _ = stream.write_all(response.as_bytes()).await;
            drop(stream);
        }
    }

    /// Server che conta le connessioni accettate e risponde con un banner
    /// generico. Si ferma alla cancellazione del token o alla chiusura del
    /// listener.
    async fn counting_server(
        listener: TcpListener,
        counter: Arc<AtomicUsize>,
        cancel: CancellationToken,
    ) {
        loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((mut stream, _)) => {
                        counter.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.write_all(b"counted\r\n").await;
                        drop(stream);
                    }
                    Err(_) => break,
                },
                _ = cancel.cancelled() => break,
            }
        }
    }

    /// Finto server HTTP che legge la richiesta, risponde con `Server: testd`
    /// e tiene la connessione aperta per `hold` (si ferma alla cancellazione
    /// del token): serve a verificare che la lettura termini alla fine degli
    /// header senza attendere la chiusura.
    async fn holding_http_server(listener: TcpListener, hold: Duration, cancel: CancellationToken) {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer).await;
            let response = "HTTP/1.1 200 OK\r\nServer: testd\r\nContent-Length: 0\r\n\r\n";
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.flush().await;
            tokio::select! {
                _ = tokio::time::sleep(hold) => {},
                _ = cancel.cancelled() => {},
            };
        }
    }

    /// Finto server SSH che invia il banner e tiene la connessione aperta per
    /// `hold` (si ferma alla cancellazione del token).
    async fn holding_ssh_server(
        listener: TcpListener,
        banner: &'static str,
        hold: Duration,
        cancel: CancellationToken,
    ) {
        if let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.write_all(banner.as_bytes()).await;
            let _ = stream.flush().await;
            tokio::select! {
                _ = tokio::time::sleep(hold) => {},
                _ = cancel.cancelled() => {},
            };
        }
    }

    // ---- sanitize_banner ----

    #[test]
    fn sanitize_rimuove_caratteri_di_controllo() {
        // NUL, BEL e CR sono caratteri di controllo: devono sparire.
        assert_eq!(sanitize_banner(b"abc\x00def\x07ghi\r", 80), "abcdefghi");
        assert_eq!(sanitize_banner(b"\x1b[0mtest", 80), "[0mtest");
    }

    #[test]
    fn sanitize_tiene_solo_la_prima_riga() {
        assert_eq!(sanitize_banner(b"prima\r\nseconda", 80), "prima");
        assert_eq!(sanitize_banner(b"una\nriga\nancora", 80), "una");
    }

    #[test]
    fn sanitize_tronca_aggiungendo_i_punti_di_punti() {
        let out = sanitize_banner("a".repeat(100).as_bytes(), 10);
        assert_eq!(out, format!("{}...", "a".repeat(10)));
        // Esattamente max_chars: nessun troncamento.
        assert_eq!(sanitize_banner(b"esatto", 6), "esatto");
        // Un carattere in piu: troncamento con "...".
        assert_eq!(sanitize_banner(b"abcdefg", 6), "abcdef...");
    }

    #[test]
    fn sanitize_utf8_non_valido_diventa_lossy() {
        // Byte non UTF-8: sostituzione lossy, nessun panic.
        let raw = [b'c', b'a', b'f', 0xc3, 0xff, 0xfe];
        let out = sanitize_banner(&raw, 80);
        assert!(
            out.starts_with("caf"),
            "atteso prefisso 'caf', ottenuto {out}"
        );
        assert!(out.chars().count() >= 3);
    }

    #[test]
    fn sanitize_taglia_spazi_in_coda_e_in_testa() {
        assert_eq!(sanitize_banner(b"  hello  ", 80), "hello");
        // Il trim precede il troncamento: gli spazi non consumano budget.
        assert_eq!(sanitize_banner(b"  abc", 3), "abc");
    }

    // ---- parse_http_response ----

    #[test]
    fn parse_http_200_con_server() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24\r\nContent-Length: 0\r\n\r\n";
        let info = parse_http_response(raw).expect("risposta HTTP valida");
        assert_eq!(info.status, 200);
        assert_eq!(info.server.as_deref(), Some("nginx/1.24"));
    }

    #[test]
    fn parse_http_404_senza_server() {
        let raw = b"HTTP/1.0 404 Not Found\r\nConnection: close\r\n\r\n";
        let info = parse_http_response(raw).expect("risposta HTTP valida");
        assert_eq!(info.status, 404);
        assert_eq!(info.server, None);
    }

    #[test]
    fn parse_http_risposta_non_http_none() {
        assert_eq!(parse_http_response(b"SSH-2.0-OpenSSH_9.6\r\n"), None);
        assert_eq!(parse_http_response(b""), None);
        assert_eq!(parse_http_response(b"garbage"), None);
        // Codice non di 3 cifre: non e una riga di stato valida.
        assert_eq!(parse_http_response(b"HTTP/1.1 20 OK\r\n\r\n"), None);
    }

    #[test]
    fn parse_http_header_server_minuscolo() {
        let raw = b"HTTP/1.1 200 OK\r\nserver: apache\r\n\r\n";
        let info = parse_http_response(raw).expect("risposta HTTP valida");
        assert_eq!(info.status, 200);
        assert_eq!(info.server.as_deref(), Some("apache"));
    }

    #[test]
    fn parse_http_valore_server_sanitize_e_troncato_a_60() {
        let lungo = "s".repeat(100);
        let raw = format!("HTTP/1.1 200 OK\r\nServer: {lungo}\r\n\r\n");
        let info = parse_http_response(raw.as_bytes()).expect("risposta HTTP valida");
        assert_eq!(
            info.server.as_deref(),
            Some(format!("{}...", "s".repeat(60)).as_str())
        );
    }

    // ---- format_banners ----

    #[test]
    fn format_banners_esempio_della_spec() {
        let items = vec![
            (22u16, "SSH-2.0-OpenSSH_9.6".to_string()),
            (80u16, "nginx/1.24 (HTTP 200)".to_string()),
        ];
        assert_eq!(
            format_banners(&items),
            "22: SSH-2.0-OpenSSH_9.6 | 80: nginx/1.24 (HTTP 200)"
        );
    }

    #[test]
    fn format_banners_lista_vuota_stringa_vuota() {
        assert_eq!(format_banners(&[]), "");
    }

    // ---- banner_ports (filtro porte) ----

    #[test]
    fn banner_ports_esclude_443_ordina_e_deduplica() {
        assert_eq!(banner_ports(&[443, 22, 80, 443, 22]), vec![22, 80]);
        assert_eq!(banner_ports(&[443]), Vec::<u16>::new());
    }

    // ---- http_request ----

    #[test]
    fn http_request_head_con_terminatori_crlf() {
        let request = http_request(ipv4([127, 0, 0, 1]));
        assert!(request.starts_with("HEAD / HTTP/1.0\r\n"));
        assert!(request.contains("Host: 127.0.0.1\r\n"));
        assert!(request.contains("User-Agent: rustscan-ip\r\n"));
        assert!(request.contains("Connection: close\r\n"));
        assert!(request.ends_with("\r\n\r\n"));
    }

    // ---- read_is_complete ----

    #[test]
    fn read_is_complete_http_headers_parziale_completo_limite() {
        // Parziale: header senza la sequenza CRLF CRLF.
        assert!(!read_is_complete(
            b"HTTP/1.1 200 OK\r\nServer: x\r\n",
            ReadMode::HttpHeaders
        ));
        // Completa: fine degli header (CRLF CRLF).
        assert!(read_is_complete(
            b"HTTP/1.1 200 OK\r\n\r\n",
            ReadMode::HttpHeaders
        ));
        // Limite raggiunto: 2048 byte senza CRLF CRLF.
        assert!(read_is_complete(
            &[b'a'; HTTP_READ_LIMIT],
            ReadMode::HttpHeaders
        ));
        // Un byte sotto il limite e senza CRLF CRLF: non completa.
        assert!(!read_is_complete(
            &[b'a'; HTTP_READ_LIMIT - 1],
            ReadMode::HttpHeaders
        ));
    }

    #[test]
    fn read_is_complete_first_line_parziale_completo_limite() {
        // Parziale: nessuna riga conclusa.
        assert!(!read_is_complete(
            b"SSH-2.0-OpenSSH_9.6",
            ReadMode::FirstLine
        ));
        // Completa: primo LF trovato.
        assert!(read_is_complete(
            b"SSH-2.0-OpenSSH_9.6\r\n",
            ReadMode::FirstLine
        ));
        // Limite raggiunto: 512 byte senza LF.
        assert!(read_is_complete(
            &[b'a'; BANNER_READ_LIMIT],
            ReadMode::FirstLine
        ));
        // Un byte sotto il limite e senza LF: non completa.
        assert!(!read_is_complete(
            &[b'a'; BANNER_READ_LIMIT - 1],
            ReadMode::FirstLine
        ));
    }

    // ---- BannerFetcher (integrazione con TcpListener effimeri) ----

    #[tokio::test]
    async fn fetch_rileva_banner_di_server_ssh_finto() {
        let (listener, port) = open_listener().await;
        let server = tokio::spawn(fake_ssh_server(listener, "SSH-2.0-Test\r\n"));
        let ctx = context(2000, vec![port]);
        let value = BannerFetcher::new().fetch(ipv4([127, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::Text(format!("{port}: SSH-2.0-Test")));
        server.await.expect("task del server finto");
    }

    #[tokio::test]
    async fn http_banner_invia_head_e_interpreta_la_risposta() {
        // La porta 80 non e legabile senza privilegi: si prova il percorso
        // HTTP chiamando http_banner direttamente su una porta effimera
        // (stesso codice usato dal fetcher per le porte HTTP note).
        let (listener, port) = open_listener().await;
        let server = tokio::spawn(fake_http_server(listener));
        let stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect al server finto");
        let cancel = CancellationToken::new();
        let result = http_banner(
            ipv4([127, 0, 0, 1]),
            port,
            stream,
            Duration::from_millis(2000),
            &cancel,
        )
        .await;
        let (p, text) = result.expect("banner HTTP atteso");
        assert_eq!(p, port);
        assert_eq!(text, "testd (HTTP 200)");
        server.await.expect("task del server finto");
    }

    #[tokio::test]
    async fn http_banner_non_aspetta_il_timeout_se_gl_header_sono_completi() {
        // Il server tiene la connessione aperta 5 s: la lettura deve
        // terminare alla fine degli header, ben prima del timeout di 1000 ms.
        let (listener, port) = open_listener().await;
        let server_cancel = CancellationToken::new();
        let server = tokio::spawn(holding_http_server(
            listener,
            Duration::from_secs(5),
            server_cancel.clone(),
        ));
        let stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect al server finto");
        let start = Instant::now();
        let result = http_banner(
            ipv4([127, 0, 0, 1]),
            port,
            stream,
            Duration::from_millis(1000),
            &CancellationToken::new(),
        )
        .await;
        let elapsed = start.elapsed();
        server_cancel.cancel();
        let (p, text) = result.expect("banner HTTP atteso");
        assert_eq!(p, port);
        assert_eq!(text, "testd (HTTP 200)");
        assert!(
            elapsed < Duration::from_millis(500),
            "lettura troppo lenta: {elapsed:?} (atteso < 500 ms)"
        );
        server.await.expect("task del server finto");
    }

    #[tokio::test]
    async fn fetch_passivo_non_aspetta_il_timeout_se_la_riga_e_completa() {
        // Il server SSH tiene la connessione aperta 5 s: fetch deve
        // terminare alla prima riga, ben prima del timeout di 1000 ms.
        let (listener, port) = open_listener().await;
        let server_cancel = CancellationToken::new();
        let server = tokio::spawn(holding_ssh_server(
            listener,
            "SSH-2.0-Test\r\n",
            Duration::from_secs(5),
            server_cancel.clone(),
        ));
        let ctx = context(1000, vec![port]);
        let start = Instant::now();
        let value = BannerFetcher::new().fetch(ipv4([127, 0, 0, 1]), &ctx).await;
        let elapsed = start.elapsed();
        server_cancel.cancel();
        assert_eq!(value, FetchValue::Text(format!("{port}: SSH-2.0-Test")));
        assert!(
            elapsed < Duration::from_millis(500),
            "fetch troppo lento: {elapsed:?} (atteso < 500 ms)"
        );
        server.await.expect("task del server finto");
    }

    #[tokio::test]
    async fn fetch_porta_chiusa_nessun_banner() {
        // Porta effimera subito liberata: sulla loopback la connect viene
        // rifiutata all'istante (porta chiusa).
        let (_, port) = open_listener().await;
        let ctx = context(1000, vec![port]);
        let value = BannerFetcher::new().fetch(ipv4([127, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::NotAvailable);
    }

    #[tokio::test]
    async fn fetch_ordina_i_banner_per_porta() {
        let (l1, p1) = open_listener().await;
        let (l2, p2) = open_listener().await;
        let s1 = tokio::spawn(fake_ssh_server(l1, "A\r\n"));
        let s2 = tokio::spawn(fake_ssh_server(l2, "B\r\n"));
        let ctx = context(2000, vec![p2, p1]); // richieste volutamente disordinate
        let value = BannerFetcher::new().fetch(ipv4([127, 0, 0, 1]), &ctx).await;
        let mut expected = vec![(p1, "A".to_string()), (p2, "B".to_string())];
        expected.sort_unstable_by_key(|(porta, _)| *porta);
        assert_eq!(value, FetchValue::Text(format_banners(&expected)));
        s1.await.expect("task del server finto");
        s2.await.expect("task del server finto");
    }

    #[tokio::test]
    async fn fetch_cancellato_not_available() {
        // Token gia cancellato: nessuna prova lanciata, NotAvailable.
        let (listener, port) = open_listener().await;
        let ctx = context(5000, vec![port]);
        ctx.cancel.cancel();
        let value = BannerFetcher::new().fetch(ipv4([127, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::NotAvailable);
        drop(listener);
    }

    // ---- BannerFetcher con cache condivisa ----

    #[tokio::test]
    async fn cache_open_sonda_solo_le_porte_della_cache() {
        // Cache con Open([A]): il banner sondata solo A, mai B (contatore a 0).
        let (listener_a, port_a) = open_listener().await;
        let (listener_b, port_b) = open_listener().await;
        let server_a = tokio::spawn(fake_ssh_server(listener_a, "A\r\n"));
        let counter = Arc::new(AtomicUsize::new(0));
        let cancel = CancellationToken::new();
        let server_b = tokio::spawn(counting_server(
            listener_b,
            Arc::clone(&counter),
            cancel.clone(),
        ));
        let cache = Arc::new(PortCache::new());
        cache.record(ipv4([127, 0, 0, 1]), PortScan::Open(vec![port_a]));
        let fetcher = BannerFetcher::with_cache(cache);
        let ctx = context(2000, vec![port_a, port_b]);
        let value = fetcher.fetch(ipv4([127, 0, 0, 1]), &ctx).await;
        match &value {
            FetchValue::Text(text) => assert!(
                text.contains(&format!("{port_a}: A")),
                "atteso banner di A, ottenuto {text}"
            ),
            other => panic!("atteso Text, ottenuto {other:?}"),
        }
        assert_eq!(
            counter.load(Ordering::SeqCst),
            0,
            "la porta B non deve essere sondata"
        );
        cancel.cancel();
        server_b.await.expect("server B");
        server_a.await.expect("server A");
    }

    #[tokio::test]
    async fn cache_open_vuota_not_available_senza_connessioni() {
        // Cache con Open(vuoto): NotAvailable e nessuna connessione.
        let (listener_a, port_a) = open_listener().await;
        let (listener_b, port_b) = open_listener().await;
        let counter = Arc::new(AtomicUsize::new(0));
        let cancel = CancellationToken::new();
        let server_a = tokio::spawn(counting_server(
            listener_a,
            Arc::clone(&counter),
            cancel.clone(),
        ));
        let server_b = tokio::spawn(counting_server(
            listener_b,
            Arc::clone(&counter),
            cancel.clone(),
        ));
        let cache = Arc::new(PortCache::new());
        cache.record(ipv4([127, 0, 0, 1]), PortScan::Open(vec![]));
        let fetcher = BannerFetcher::with_cache(cache);
        let ctx = context(1000, vec![port_a, port_b]);
        let value = fetcher.fetch(ipv4([127, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::NotAvailable);
        assert_eq!(counter.load(Ordering::SeqCst), 0);
        cancel.cancel();
        server_a.await.expect("server A");
        server_b.await.expect("server B");
    }

    #[tokio::test]
    async fn cache_failed_not_available_senza_connessioni() {
        // Cache con Failed: NotAvailable e nessuna connessione.
        let (listener_a, port_a) = open_listener().await;
        let (listener_b, port_b) = open_listener().await;
        let counter = Arc::new(AtomicUsize::new(0));
        let cancel = CancellationToken::new();
        let server_a = tokio::spawn(counting_server(
            listener_a,
            Arc::clone(&counter),
            cancel.clone(),
        ));
        let server_b = tokio::spawn(counting_server(
            listener_b,
            Arc::clone(&counter),
            cancel.clone(),
        ));
        let cache = Arc::new(PortCache::new());
        cache.record(ipv4([127, 0, 0, 1]), PortScan::Failed);
        let fetcher = BannerFetcher::with_cache(cache);
        let ctx = context(1000, vec![port_a, port_b]);
        let value = fetcher.fetch(ipv4([127, 0, 0, 1]), &ctx).await;
        assert_eq!(value, FetchValue::NotAvailable);
        assert_eq!(counter.load(Ordering::SeqCst), 0);
        cancel.cancel();
        server_a.await.expect("server A");
        server_b.await.expect("server B");
    }

    #[tokio::test]
    async fn cache_senza_voce_sonda_tutte_le_porte() {
        // Nessuna voce per l'IP: comportamento attuale, sondate entrambe.
        let (listener_a, port_a) = open_listener().await;
        let (listener_b, port_b) = open_listener().await;
        let server_a = tokio::spawn(fake_ssh_server(listener_a, "A\r\n"));
        let server_b = tokio::spawn(fake_ssh_server(listener_b, "B\r\n"));
        let cache = Arc::new(PortCache::new()); // vuota: nessuna voce per l'IP
        let fetcher = BannerFetcher::with_cache(cache);
        let ctx = context(2000, vec![port_a, port_b]);
        let value = fetcher.fetch(ipv4([127, 0, 0, 1]), &ctx).await;
        let mut expected = vec![(port_a, "A".to_string()), (port_b, "B".to_string())];
        expected.sort_unstable_by_key(|(porta, _)| *porta);
        assert_eq!(value, FetchValue::Text(format_banners(&expected)));
        server_a.await.expect("server A");
        server_b.await.expect("server B");
    }

    #[test]
    fn name_e_stabile() {
        assert_eq!(BannerFetcher::new().name(), "banner");
    }
}
