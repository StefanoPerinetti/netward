//! Rilevamento di risorse di sistema esaurite (file descriptor, buffer di
//! rete) e calcolo della concorrenza sicura in base al limite di file.

/// File descriptor riservati al processo: non vanno mai conceduti alle
/// connessioni di rete (socket, file di log, ecc.).
const RESERVED_FDS: u64 = 64;

/// Tetto massimo fino al quale si prova ad alzare il limite soft dei file
/// descriptor. Su macOS il limite hard puo risultare illimitato ma il valore
/// accettato dal sistema e minore (vedi `kern.maxfilesperproc`).
/// Usata solo dal codice Unix (vedi `raise_fd_limit`).
#[cfg(unix)]
const FD_LIMIT_CEILING: u64 = 10240;

/// True se l'errore indica file descriptor esauriti: EMFILE (24, troppi file
/// per il processo) o ENFILE (23, troppi file nel sistema).
pub fn is_fd_exhausted(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(24) | Some(23))
}

/// True se l'errore indica risorse di sistema esaurite: file descriptor
/// (EMFILE/ENFILE) oppure buffer di rete (ENOBUFS: 55 su macOS, 105 su
/// Linux). Su altri sistemi conta solo is_fd_exhausted.
pub fn is_resource_exhausted(e: &std::io::Error) -> bool {
    if is_fd_exhausted(e) {
        return true;
    }
    match e.raw_os_error() {
        Some(55) if cfg!(target_os = "macos") => true,
        Some(105) if cfg!(target_os = "linux") => true,
        _ => false,
    }
}

/// Limite soft attuale di file descriptor del processo (RLIMIT_NOFILE).
/// `None` se il valore non e determinabile (piattaforma non supportata o
/// syscall fallita). Su piattaforme non Unix il limite non e determinabile:
/// si ritorna sempre `None`. Non va mai in panic.
#[cfg(unix)]
pub fn current_fd_limit() -> Option<u64> {
    rlimit::Resource::NOFILE.get_soft().ok()
}

/// Limite soft attuale di file descriptor del processo. Su piattaforme non
/// Unix il limite non e determinabile: si ritorna sempre `None`.
#[cfg(not(unix))]
pub fn current_fd_limit() -> Option<u64> {
    None
}

/// Prova ad alzare il limite soft dei file descriptor fino al massimo
/// consentito, con tetto di [`FD_LIMIT_CEILING`]. Ritorna il limite soft
/// risultante, `None` solo se non determinabile. Un fallimento non e un
/// errore fatale: in tal caso si ritenta la sola lettura del limite
/// attuale. Non va mai in panic. Su piattaforme non Unix il limite non e
/// determinabile ne alzabile: si ritorna sempre `None`.
#[cfg(unix)]
pub fn raise_fd_limit() -> Option<u64> {
    match rlimit::increase_nofile_limit(FD_LIMIT_CEILING) {
        Ok(limit) => Some(limit),
        Err(_) => current_fd_limit(),
    }
}

/// Prova ad alzare il limite soft dei file descriptor. Su piattaforme non
/// Unix il limite non e determinabile ne alzabile: si ritorna sempre `None`.
#[cfg(not(unix))]
pub fn raise_fd_limit() -> Option<u64> {
    None
}

/// Limite di file descriptor effettivo da usare per calcolare la
/// concorrenza: su Unix il limite soft attuale (RLIMIT_NOFILE), con il
/// predefinito 256 se non determinabile. Su piattaforme non Unix (Windows)
/// non esiste RLIMIT_NOFILE: si ritorna `u64::MAX`, cioe nessun limite di
/// file da rispettare, per non ridurre la concorrenza senza motivo.
#[cfg(unix)]
pub fn effective_fd_limit() -> u64 {
    current_fd_limit().unwrap_or(256)
}

/// Limite di file descriptor effettivo da usare per calcolare la
/// concorrenza. Su piattaforme non Unix (Windows) non esiste un limite di
/// file descriptor (nessun RLIMIT_NOFILE): si ritorna `u64::MAX`, cioe
/// nessun limite da rispettare.
#[cfg(not(unix))]
pub fn effective_fd_limit() -> u64 {
    u64::MAX
}

/// Calcola quante host possono essere scansionate in parallelo senza
/// esaurire i file descriptor. `requested` e il numero di host desiderato,
/// `fd_limit` il limite di file del processo, `ports_in_parallel` le connect
/// TCP simultanee per host. Per ogni host si contano
/// `ports_in_parallel.min(32) + 4` file; il risultato e limitato tra 1 e
/// `requested.max(1)` (clamp panica se min > max, da cui il max(1)).
pub fn safe_concurrency(requested: usize, fd_limit: u64, ports_in_parallel: usize) -> usize {
    if fd_limit <= RESERVED_FDS {
        return 1;
    }
    let per_host = (ports_in_parallel.min(32) + 4) as u64;
    let available = (fd_limit - RESERVED_FDS) / per_host;
    let max = requested.max(1) as u64;
    available.clamp(1, max) as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn is_fd_exhausted_rileva_emfile_e_enfile() {
        assert!(is_fd_exhausted(&Error::from_raw_os_error(24))); // EMFILE
        assert!(is_fd_exhausted(&Error::from_raw_os_error(23))); // ENFILE
    }

    #[test]
    fn is_fd_exhausted_ignora_altri_errori() {
        assert!(!is_fd_exhausted(&Error::new(
            ErrorKind::ConnectionRefused,
            "rifiuto"
        )));
        assert!(!is_fd_exhausted(&Error::new(
            ErrorKind::TimedOut,
            "timeout"
        )));
        assert!(!is_fd_exhausted(&Error::new(
            ErrorKind::NotFound,
            "assente"
        )));
    }

    #[test]
    fn is_resource_exhausted_incluse_fd_e_buffer_di_rete() {
        // Stessi casi di is_fd_exhausted.
        assert!(is_resource_exhausted(&Error::from_raw_os_error(24)));
        assert!(is_resource_exhausted(&Error::from_raw_os_error(23)));
        // ENOBUFS: codice diverso per sistema operativo.
        #[cfg(target_os = "macos")]
        assert!(is_resource_exhausted(&Error::from_raw_os_error(55)));
        #[cfg(target_os = "linux")]
        assert!(is_resource_exhausted(&Error::from_raw_os_error(105)));
        // Altri errori: no.
        assert!(!is_resource_exhausted(&Error::new(
            ErrorKind::ConnectionRefused,
            "rifiuto"
        )));
        assert!(!is_resource_exhausted(&Error::new(
            ErrorKind::TimedOut,
            "timeout"
        )));
    }

    #[cfg(unix)]
    #[test]
    fn raise_fd_limit_non_decresce_il_limite() {
        let before = current_fd_limit();
        let raised = raise_fd_limit();
        // Il limite risultante non puo essere inferiore a quello precedente.
        if let (Some(before), Some(raised)) = (before, raised) {
            assert!(raised >= before, "limite decresciuto: {before} -> {raised}");
            let after = current_fd_limit();
            assert!(after.is_some(), "il limite deve restare leggibile");
            assert!(after.unwrap() >= before, "current_fd_limit non decresce");
        }
    }

    #[test]
    fn safe_concurrency_casi_noti() {
        // 192/7 = 27 host da 7 file ciascuno.
        assert_eq!(safe_concurrency(200, 256, 3), 27);
        // 100 porte contano 32: per_host = 36, 192/36 = 5.
        assert_eq!(safe_concurrency(200, 256, 100), 5);
        // Risorse abbondanti: il limite e il numero richiesto.
        assert_eq!(safe_concurrency(200, 10240, 3), 200);
        // Limite sotto la riserva: sempre almeno 1.
        assert_eq!(safe_concurrency(200, 50, 3), 1);
        // Richiesta nulla: il minimo e 1.
        assert_eq!(safe_concurrency(0, 256, 3), 1);
    }

    /// Su piattaforme non Unix il limite di file descriptor non e
    /// determinabile ne alzabile: entrambe le funzioni devono restituire
    /// `None` senza panic.
    #[cfg(not(unix))]
    #[test]
    fn limiti_di_file_non_determinabili_su_piattaforme_non_unix() {
        assert_eq!(current_fd_limit(), None);
        assert_eq!(raise_fd_limit(), None);
    }

    /// Con limite illimitato (u64::MAX, come su Windows) la concorrenza
    /// non viene ridotta: il risultato e al massimo `requested`, senza
    /// overflow nel calcolo `fd_limit - RESERVED_FDS`.
    #[test]
    fn safe_concurrency_con_limite_illimitato_restituisce_requested() {
        assert_eq!(safe_concurrency(200, u64::MAX, 11), 200);
    }

    /// Su piattaforme non Unix non esiste un limite di file: il limite
    /// effettivo e illimitato (nessun RLIMIT_NOFILE da rispettare).
    #[cfg(not(unix))]
    #[test]
    fn effective_fd_limit_su_non_unix_e_illimitato() {
        assert_eq!(effective_fd_limit(), u64::MAX);
    }

    /// Su Unix il limite effettivo e sempre positivo (limite attuale o
    /// predefinito 256).
    #[cfg(unix)]
    #[test]
    fn effective_fd_limit_su_unix_e_positivo() {
        assert!(effective_fd_limit() > 0);
    }
}
