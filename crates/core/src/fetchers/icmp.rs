//! Ping ICMP non privilegiato tramite socket SOCK_DGRAM + IPPROTO_ICMP.
//!
//! Il file non contiene blocchi non sicuri: la lettura del socket usa
//! `std::io::Read` (implementato da socket2 per `Socket` e per `&Socket`),
//! senza buffer `MaybeUninit`.

use crate::limits;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io::{ErrorKind, Read, Result as IoResult};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

const ICMP_ECHO_REQUEST: u8 = 8;
const ICMP_ECHO_REPLY: u8 = 0;
const PACKET_SIZE: usize = 16;
const RECV_BUFFER_SIZE: usize = 1500;

/// Esito di una prova ICMP verso un singolo host.
#[derive(Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Host vivo: tempo di risposta in millisecondi.
    Alive(u32),
    /// Nessuna risposta entro il timeout (o errore di invio).
    TimedOut,
    /// Creazione del socket ICMP fallita: serve il fallback TCP.
    SocketUnavailable,
    /// Risorse di sistema esaurite (file aperti o buffer di rete): risultato
    /// non affidabile, non va trattato come host morto.
    ResourceExhausted,
}

/// Esegue una prova ICMP echo verso `dest`. E bloccante: va chiamata dentro
/// `tokio::task::spawn_blocking` (regola 7 di AGENTS.md).
///
/// Su macOS il socket SOCK_DGRAM ICMP funziona senza root; su Linux richiede
/// net.ipv4.ping_group_range, altrimenti si ritorna SocketUnavailable.
pub fn icmp_ping(dest: Ipv4Addr, timeout: Duration) -> ProbeOutcome {
    let socket = match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)) {
        Ok(socket) => socket,
        Err(error) => return classify_socket_error(&error),
    };
    let start = Instant::now();
    if let Err(error) = send_echo_request(&socket, dest, timeout) {
        // Errore di invio: se dipende dalle nostre risorse il risultato non
        // e affidabile, altrimenti host considerato morto.
        return classify_send_error(&error);
    }
    wait_echo_reply(&socket, start, timeout, dest)
}

/// Classifica un errore di creazione del socket ICMP: file descriptor
/// esauriti -> ResourceExhausted (risultato non affidabile), qualsiasi altro
/// errore -> SocketUnavailable (serve il fallback TCP).
fn classify_socket_error(e: &std::io::Error) -> ProbeOutcome {
    if limits::is_fd_exhausted(e) {
        ProbeOutcome::ResourceExhausted
    } else {
        ProbeOutcome::SocketUnavailable
    }
}

/// Classifica un errore di invio ICMP: risorse di sistema esaurite (file
/// aperti o buffer di rete) -> ResourceExhausted, qualsiasi altro errore ->
/// TimedOut (host considerato morto).
fn classify_send_error(e: &std::io::Error) -> ProbeOutcome {
    if limits::is_resource_exhausted(e) {
        ProbeOutcome::ResourceExhausted
    } else {
        ProbeOutcome::TimedOut
    }
}

/// Imposta i timeout e invia la echo request. Err se l'invio fallisce.
fn send_echo_request(socket: &Socket, dest: Ipv4Addr, timeout: Duration) -> IoResult<()> {
    socket.set_write_timeout(Some(timeout))?;
    let addr = SockAddr::from(SocketAddrV4::new(dest, 0));
    socket.send_to(&build_echo_request(), &addr).map(|_| ())
}

/// Attende una ICMP echo reply fino alla scadenza del deadline.
/// La reply va validata con parse_echo_reply: su macOS il kernel non
/// filtra per identifier e possono arrivare reply destinati ad altri host.
fn wait_echo_reply(
    socket: &Socket,
    start: Instant,
    timeout: Duration,
    dest: Ipv4Addr,
) -> ProbeOutcome {
    let deadline = start + timeout;
    let mut buffer = [0u8; RECV_BUFFER_SIZE];
    // `Read` e implementato per `&Socket` (socket2 0.5): `read` usa `recv`
    // e scrive nel buffer solo i byte effettivamente ricevuti.
    let mut reader = socket;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return ProbeOutcome::TimedOut;
        }
        if socket.set_read_timeout(Some(deadline - now)).is_err() {
            return ProbeOutcome::TimedOut;
        }
        match reader.read(&mut buffer) {
            Ok(len) if len >= 8 => {
                let packet = &buffer[..len];
                if let Some(rtt_ms) = parse_echo_reply(packet, start, dest) {
                    return ProbeOutcome::Alive(rtt_ms);
                }
            }
            Ok(_) => continue, // pacchetto non correlato: si continua fino alla scadenza
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return ProbeOutcome::TimedOut,
        }
    }
}

/// Estrae il RTT (millisecondi) se il pacchetto e una echo reply.
/// None se non e una reply (es. unreachable), se la sorgente non coincide
/// con `dest`, o se il pacchetto e troncato.
fn parse_echo_reply(packet: &[u8], start: Instant, dest: Ipv4Addr) -> Option<u32> {
    let offset = icmp_offset(packet)?;
    if packet.get(offset) != Some(&ICMP_ECHO_REPLY) {
        return None;
    }
    // Su macOS il socket DGRAM ICMP non filtra per identifier e consegna il
    // pacchetto IP completo: verifichiamo che la sorgente sia l'host
    // pingato, altrimenti in uno scanner concorrente potremmo accettare
    // l'echo reply destinato a un altro host. Su Linux (offset 0) il kernel
    // filtra gia per identifier e il controllo non serve.
    if offset > 0 && packet[12..16] != dest.octets() {
        return None;
    }
    Some(elapsed_ms(start))
}

/// Offset del primo byte ICMP. Su macOS il socket DGRAM ICMP consegna il
/// pacchetto IP completo (header incluso), su Linux senza header. Rilevare
/// l'header IPv4 e sicuro: il tipo ICMP e sempre < 64, quindi il nibble di
/// versione (primi 4 bit) puo valere 4 solo su un vero header IP.
fn icmp_offset(packet: &[u8]) -> Option<usize> {
    let first = *packet.first()?;
    if first >> 4 == 4 && packet.len() > 9 && packet[9] == 1 {
        // Header IPv4 presente: il tipo ICMP sta dopo l'IHL.
        let header_len = usize::from(first & 0x0f) * 4;
        if header_len >= 8 && packet.len() >= header_len + 8 {
            return Some(header_len);
        }
        return None;
    }
    Some(0)
}

/// Costruisce una ICMP echo request (type 8, code 0) con checksum valido.
/// Payload a zero: 8 byte di header + 8 byte di payload.
fn build_echo_request() -> [u8; PACKET_SIZE] {
    let mut packet = [0u8; PACKET_SIZE];
    packet[0] = ICMP_ECHO_REQUEST;
    packet[4..6].copy_from_slice(&(std::process::id() as u16).to_be_bytes());
    packet[6..8].copy_from_slice(&1u16.to_be_bytes()); // sequence
    let sum = checksum(&packet);
    packet[2..4].copy_from_slice(&sum.to_be_bytes());
    packet
}

/// Checksum a complementazione di uno (RFC 1071) su parole da 16 bit.
fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for pair in chunks {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    if let Some(last) = remainder.first() {
        sum += u32::from(*last);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Millisecondi trascorsi da `start`, saturati a u32::MAX.
fn elapsed_ms(start: Instant) -> u32 {
    u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_request_ha_checksum_valida() {
        let packet = build_echo_request();
        // Con il checksum incluso, la verifica a uno deve dare zero (RFC 1071).
        assert_eq!(checksum(&packet), 0u16);
        assert_eq!(packet[0], ICMP_ECHO_REQUEST);
        assert_eq!(packet[1], 0);
    }

    #[test]
    fn parse_rileva_reply_con_e_senza_header_ip() {
        let start = Instant::now();
        let dest = Ipv4Addr::new(192, 0, 2, 1);
        // Stile Linux: type ICMP a offset 0 (echo reply = 0), nessun check sorgente.
        let linux = [0u8, 0, 0, 0, 0, 0, 0, 1];
        assert!(parse_echo_reply(&linux, start, dest).is_some());
        // Stile macOS: header IPv4 (IHL 5) con sorgente = dest: reply accettata.
        let mut mac = vec![0x45u8; 20];
        mac[9] = 1; // protocollo ICMP
        mac[12..16].copy_from_slice(&dest.octets());
        mac.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        assert!(parse_echo_reply(&mac, start, dest).is_some());
        // Reply macOS con sorgente diversa (echo di un altro host): rifiutata.
        let mut stray = vec![0x45u8; 20];
        stray[9] = 1;
        stray[12..16].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
        stray.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        assert!(parse_echo_reply(&stray, start, dest).is_none());
        // Un ICMP unreachable (type 3) non e una reply: None.
        let unreachable = [3u8, 0, 0, 0, 0, 0, 0, 1];
        assert!(parse_echo_reply(&unreachable, start, dest).is_none());
    }

    #[test]
    fn icmp_ping_localhost_risponde() {
        // La loopback risponde sempre: Alive atteso. SocketUnavailable e
        // ResourceExhausted sono accettati solo se l'ambiente vieta i socket
        // DGRAM ICMP o le risorse sono esaurite (niente panic).
        match icmp_ping(Ipv4Addr::LOCALHOST, Duration::from_millis(500)) {
            ProbeOutcome::Alive(rtt_ms) => assert!(rtt_ms < 1000),
            ProbeOutcome::SocketUnavailable | ProbeOutcome::ResourceExhausted => {}
            ProbeOutcome::TimedOut => panic!("localhost deve rispondere al ping"),
        }
    }

    #[test]
    fn classify_socket_error_distingue_risorse_da_socket_non_disponibile() {
        use std::io::Error;
        // EMFILE/ENFILE: le risorse del nostro processo sono esaurite.
        assert_eq!(
            classify_socket_error(&Error::from_raw_os_error(24)),
            ProbeOutcome::ResourceExhausted
        );
        assert_eq!(
            classify_socket_error(&Error::from_raw_os_error(23)),
            ProbeOutcome::ResourceExhausted
        );
        // Ogni altro errore: socket non disponibile, serve il fallback TCP.
        assert_eq!(
            classify_socket_error(&Error::new(ErrorKind::PermissionDenied, "vietato")),
            ProbeOutcome::SocketUnavailable
        );
        assert_eq!(
            classify_socket_error(&Error::new(ErrorKind::Unsupported, "non supportato")),
            ProbeOutcome::SocketUnavailable
        );
    }

    #[test]
    fn classify_send_error_distingue_risorse_da_timeout() {
        use std::io::Error;
        // EMFILE/ENFILE: risorse esaurite, risultato non affidabile.
        assert_eq!(
            classify_send_error(&Error::from_raw_os_error(24)),
            ProbeOutcome::ResourceExhausted
        );
        assert_eq!(
            classify_send_error(&Error::from_raw_os_error(23)),
            ProbeOutcome::ResourceExhausted
        );
        // ENOBUFS: codice diverso per sistema operativo.
        #[cfg(target_os = "macos")]
        assert_eq!(
            classify_send_error(&Error::from_raw_os_error(55)),
            ProbeOutcome::ResourceExhausted
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            classify_send_error(&Error::from_raw_os_error(105)),
            ProbeOutcome::ResourceExhausted
        );
        // Ogni altro errore (es. rete non raggiungibile): host morto.
        assert_eq!(
            classify_send_error(&Error::new(ErrorKind::TimedOut, "timeout")),
            ProbeOutcome::TimedOut
        );
        assert_eq!(
            classify_send_error(&Error::new(ErrorKind::ConnectionRefused, "rifiuto")),
            ProbeOutcome::TimedOut
        );
    }
}
