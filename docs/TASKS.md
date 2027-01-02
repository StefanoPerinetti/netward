# TASKS

Un task per volta, un commit per task. Un task e finito solo con
`make fix && make check` verde, ripetuto piu volte se il task riguarda test
sensibili al tempo. I prompt sono nel documento del progetto
(sezioni 7, 10, 11, 12 e 13).

Legenda: [x] fatto, [ ] da fare.

## Fase 0: fondamenta

- [x] T0.1 Setup workspace e `make check`
- [x] T0.2 Scheletro di tipi e trait in `core`

## Fase 1: core (tag `fase-1`)

- [x] T1.1 `target.rs`: parsing di IP, range, CIDR ed elenchi
- [x] T1.2 `fetchers/ping.rs`: ICMP non privilegiato con fallback TCP
- [x] T1.3 `fetchers/hostname.rs`: reverse DNS
- [x] T1.4 `fetchers/ports.rs`: TCP connect scan
- [x] T1.5 `scanner.rs`: concorrenza, eventi, cancellazione
- [x] T1.6 `export.rs`: CSV, JSON, TXT

## Fase 2: CLI (tag `fase-2`)

- [x] T2.1 Parsing di porte e target
- [x] T2.2 Scansione, tabella e barra di avanzamento
- [x] T2.3 Export da riga di comando
- [x] T2.4 Test d'integrazione con `assert_cmd`

## Fase 3: GUI (tag `fase-3`)

- [x] T3.1 `state.rs`: logica di stato
- [x] T3.2 `worker.rs`: ponte con il runtime tokio
- [x] T3.3 Finestra, controlli e tabella in streaming
- [x] T3.4 Ordinamento, filtri, colonne e ridimensionamento
- [x] T3.4-fix Glifo della freccia di ordinamento (testo ASCII)
- [x] T3.4-fix2 Menu "Colonne" bloccato con una sola colonna visibile
- [x] T3.4-refactor `toggle_column` spostato in `state.rs`
- [x] T3.5a Export dalla GUI
- [x] T3.5b Finestra delle preferenze

## Fase 4: funzionalita avanzate

Setup manuale (a carico dell'utente, prima dei task):

- [x] T4.S1 Sostituire `AGENTS.md` e `docs/SPEC.md` con le versioni nuove
- [x] T4.S2 Aggiungere `serde` e `toml` a `crates/gui/Cargo.toml`
- [x] T4.S3 Scaricare il registro OUI dell'IEEE e generare
      `crates/core/data/oui.tsv` con `scripts/make_oui.py`
- [x] T4.S4 `make fix && make check` e commit

Task per il modello:

- [x] T4.0 Registro dei fetcher: `default_fetchers()` in `core`, usato da CLI e GUI
- [x] T4.1 Preferenze su file TOML (`settings.rs`, scrittura atomica)
- [x] T4.1-fix Test di `App` indipendenti dal vero `config.toml`
      (`App::with_config_path`)
- [x] T4.1-fix3 Test di stop deterministico: `Worker::start_with_fetchers` e
      fetcher finti (il test attuale scansiona una /16 con i fetcher di rete
      veri e fallisce con `ulimit -n 256`, il limite predefinito di macOS)
- [x] T4.1-fix5 Messaggio su una sola riga, in italiano, per `config.toml` non valido
- [x] Commit di T4.1 (solo con `make check` verde anche con `ulimit -n 256`,
      ripetuto 5 volte)
- [x] T4.2-pre Rinominare `fetchers/mac.rs` (codice ICMP della Fase 1) in
      `fetchers/icmp.rs` e aggiornare `#[path]` in `ping.rs`; libera il nome `mac.rs`
      per il MacFetcher (a mano, commit separato)
- [x] T4.2 `fetchers/mac.rs`: MAC da `arp -n` (macOS). Parsing provato sugli output
      reali; verifica su LAN PENDENTE (vedi T4.2-bis)
- [x] T4.2-fix Test `#[ignore]` indipendente dalla rete: IP da `NETWARD_TEST_IP`,
      output grezzo di `arp` nel messaggio di errore, warm-up solo nel test
- [ ] T4.2-bis (decisione, Fase 6) Causa individuata: macOS 27 limita per
      scelta di privacy la lettura dei MAC degli altri host (tabella ARP) ai
      processi senza l'entitlement com.apple.developer.networking.topology-observation
      (restricted: serve un bundle .app firmato con un profilo di provisioning).
      Spiega perche arp/netstat lanciati da un nostro binario vedono una tabella vuota,
      mentre gli stessi comandi sotto Python (programma Apple) la vedono. Mac di
      sviluppo: macOS 27.3 (build 26C62). Opzioni:
      A) accettare che il MAC sia "se disponibile" (macOS <= 26, altri sistemi);
      B) bundle .app firmato con l'entitlement (Apple: disponibile a tutti gli
         sviluppatori, capability "Network Topology Observation" in Xcode 27;
         restricted, quindi serve un profilo di provisioning incorporato nel
         bundle; per distribuire fuori dall'App Store serve Developer ID). Verificato
         il 23/12/2026: con firma ad-hoc e permesso "Rete locale" concesso i MAC
         restano vuoti. La lettura in-process (sysctl NET_RT_FLAGS_PRIV) richiederebbe
         un unsafe o una dipendenza; non e noto se `arp` figlio del processo con
         l'entitlement veda la tabella;
      C) importare l'output di `arp -an` lanciato dall'utente in Terminale
         (`arp -an | netward --arp-stdin ...`): i processi Apple lanciati da
         Terminale vedono la tabella, il nostro programma la riceve da stdin;
      D) MAC da NetBIOS node status (vedi T6.1) per gli host che rispondono.
      Verificato il 23/12/2026 su macOS 27.3: dallo shell la tabella ARP ha 10-11
      voci complete; dal nostro binario `arp -an` (diretto o tramite xargs,
      time, python3 di Apple) restituisce una tabella VUOTA: la restrizione si
      eredita lungo tutto l'albero dei processi. Un genitore con Developer ID
      la vede (Visual Studio Code: 11 voci; il Java incluso in Angry IP Scanner,
      firmato BellSoft, mostra i MAC). Non bastano firma ad-hoc, certificato
      auto-firmato ne "Apple Development" gratuito: sembra servire l'identita di
      distribuzione (Developer ID, 99 USD l'anno), non verificato. Non si prova
      ad aggirare la protezione. Nota: i MAC di molti telefoni sono privati
      (secondo carattere 2, 6, a, e): il produttore non si ricava; `arp` stampa
      ottetti senza zero iniziale (`24:77:3:65:85:e4`).
      Verificato il 28/12/2026: su macOS 26 la tabella ARP si legge dal nostro
      binario senza restrizioni (MAC e vendor compaiono); la limitazione
      riguarda macOS 27. Risolto in pratica con `--arp-file` (T6.11b) e con il
      riconoscimento via ARP (T6.11); resta aperta solo la decisione sul
      Developer ID (T6.6), non urgente.
- [x] T4.2-pre2 (facoltativo) Eliminare l'unico `unsafe` di `icmp.rs` leggendo il
      socket con `std::io::Read`
- [x] T4.3 `fetchers/vendor.rs`: vendor dal database OUI
      (dipende da T4.2 e da T4.S3)
- [x] T4.4 `fetchers/banner.rs`: banner dei servizi e web server (solo HTTP)
- [x] T4.4b-1 Colonne MAC, Vendor e Banner in export (CSV/TXT) e nella tabella
      della CLI (le colonne opzionali vuote non vengono mostrate)
- [x] T4.4b-2 Colonne MAC, Vendor e Banner nella GUI (`state.rs`, `settings.rs`,
      `app.rs`); Banner nascosta di default; modifica interfacce congelate con
      approvazione esplicita
- [x] T4.4b-3 Una sola colonna `remainder` (l'ultima visibile)
- [x] T4.4b-4 Scorrimento orizzontale della tabella (`ScrollArea::horizontal`)
- [x] T4.4b-5 Barra orizzontale visibile solo quando serve (`VisibleWhenNeeded`, stile solido)
- [x] T4.4b-6 Larghezza minima dell'ultima colonna per tipo (Banner 320) e barra
      orizzontale sul bordo inferiore anche con poche righe (`auto_shrink`)

Verifica finale della fase e tag `fase-4`.

## Fase 5: rifinitura e robustezza

Priorita alta, emersa dai test: con il limite predefinito di macOS (256 file
aperti) una scansione con molta concorrenza puo esaurire i file e dare risultati
sbagliati (porte "chiuse" e host "morti" che in realta non lo sono).

- [x] T5.1a `limits.rs`: riconoscere l'errore "troppi file aperti", ritentare e
      riportarlo come errore (non come porta chiusa o host morto);
      funzione pura `safe_concurrency`
- [x] T5.1a-fix Con ping Dead o Error gli altri fetcher non partono (visto con
      `ulimit -n 80`: 185 host su 256 avevano ping e ports in errore insieme)
- [x] T5.1b Alzare il limite di file aperti all'avvio (CLI e GUI) e ridurre
      automaticamente la concorrenza in `start_scan` (richiede la dipendenza
      `rlimit`, aggiunta dall'utente)
- [x] T5.1c Segnalare in CLI e GUI gli host con errori di risorse
      (include: CSV `alive = error` e avviso visibile di concorrenza ridotta,
      il `tracing::warn!` del core non si vede perche manca un subscriber)
      (stato "errore", riepilogo finale)
- [x] T5.1c-fix GUI: il riepilogo degli host non verificati non deve sparire quando
      c'e gia l'avviso di concorrenza ridotta (oggi `status_message` ne ospita uno solo)
- [ ] T5.2 (priorita bassa: su macOS 27 il MAC non e disponibile e non si
      puo verificare sulla LAN) Cache ARP condivisa tra `MacFetcher` e `VendorFetcher`
      (una sola lettura per scansione)
- [x] T5.2b Evitare le attese doppie: su una porta filtrata `PortsFetcher` e
      `BannerFetcher` aspettano ciascuno un timeout (visto: 2,0 s per un solo host
      con timeout 1000 ms). Soluzione: `PortCache` condivisa, creata in
      `default_fetchers()`; il banner sonda solo le porte risultate aperte.
      Il trait `Fetcher` non cambia
- [x] T5.2b-fix Il banner non aspetta il timeout se la risposta e gia completa
      (router: `-p 80` costa 1,0 s perche non chiude la connessione); fine lettura
      alla fine degli header HTTP o alla prima riga
- [ ] T5.2c (facoltativo, bassa priorita) Con un limite di file bloccato e basso la
      concorrenza e calcolata sul caso peggiore (porte aperte) anche per gli host
      morti, che usano un solo file: 260 s per una /24 con limite 20. Valutare due
      soglie (fase ping piu larga, fase porte piu stretta)
- [x] T5.3 Spostare in `core` il parsing delle porte, oggi duplicato in `cli` e `gui`
- [x] T5.4 Prove di carico su una /16: tempo, memoria, GUI con 65.536 righe;
      correzione dei colli di bottiglia trovati
      Misure (release): /23 di ufficio 510 host in 6,0 s, 11,6 MB; 127.0.0.0/16
      65.534 host in 328,4 s (= 65.534 / 200 x 1 s di timeout), 119 MB, CPU < 3%.
      Il tempo e dominato dai timeout degli host morti: `-t` piu basso lo riduce.
- [ ] T5.4d (facoltativo) Memoria circa 1,6 KB per host: a MAX_TARGETS (2^20)
      sarebbero circa 1,7 GB. Valutare di non creare un task per host in anticipo
- [x] T5.4b Gli indirizzi di rete e di broadcast (`.0` e `.255` in una /24) non
      sono host: `parse_targets` li salta per i CIDR piu piccoli di /31 (come
      `ipnet::hosts()`); test e riga in `SPEC.md`
- [ ] T5.4c README: il rilevamento si basa sul ping (ICMP o TCP): su Wi-Fi molti
      telefoni rispondono tardi o per niente; consigliare `-t 2000`
- [x] T5.5 Tolleranza agli errori della CLI: file di output verificato prima della
      scansione, Ctrl-C esce con 130 (era `i32::from(bool)` = 1), `-t 0` e
      `--threads 0` rifiutati, messaggi sui target in italiano, pipe chiusa senza panic
- [ ] T5.5b (GUI) Batteria a mano: campi vuoti, IP non valido, Avvia/Ferma ripetuti,
      export su percorso non scrivibile, chiusura durante una scansione
- [ ] T5.5c Accenti nei messaggi per l'utente ("e" al posto di "è" in
      "non e un indirizzo IPv4 valido"): CLI, core, GUI; aggiornare i test
- [x] T5.5d Rinomina del progetto in **Netward** (crate `netward-core`, `netward-cli`,
      `netward-gui`; binari `netward` e `netward-gui`; cartella delle preferenze
      `Netward`; User-Agent del banner `netward`); script a mano, commit a parte
      prima di README e bundle `.app`
- [x] T5.6a README in inglese (`README.md`) e in italiano (`README-it.md`)
- [x] T5.6 Documentazione (README, uso, limiti) e licenza (GPL-3.0-or-later,
      da confermare; file LICENSE dal sito GNU)
      (da dichiarare: il banner invia una richiesta HEAD alle porte HTTP,
      visibile nei log degli host; uso solo su reti proprie o autorizzate)
- [ ] T5.6b (facoltativo) Con colonne che sforano la finestra la barra verticale
      resta fuori vista finche non si scorre a destra: intestazione e barra
      verticale fisse fuori dall'area scorrevole
- [x] T5.6c Licenze delle dipendenze: `deny.toml` con elenco ammesso e eccezione per
      `epaint_default_fonts` (OFL-1.1 e Ubuntu Font License 1.0, da verificare la
      compatibilita con la GPL-3.0); file `THIRD-PARTY-LICENSES` generato (per
      esempio con `cargo about`) e incluso nelle release e nel bundle `.app`
- [x] T5.7 Bundle `.app` per macOS, con `NSLocalNetworkUsageDescription` e firma ad-hoc
- [x] T5.8 Pulizia finale: rimozione dei `#![allow(...)]` residui e controllo con
      `grep -rn "unwrap()\|unsafe" crates`; tag `v0.1.0`
- [x] T5.9 Aggiornamento `hickory-resolver` da 0.24 a 0.26.4 (risolve 12 advisory
      RUSTSEC su hickory-proto/hickory-resolver; rimossa la voce ignore
      RUSTSEC-2026-0551 da `deny.toml`). Feature attive solo `system-config` e
      `tokio`; `dnssec` non abilitata. `hostname.rs` adattato alla nuova API
      (`TokioResolver::builder_tokio()`, lookup PTR su `Name::from(ip)`);
      comportamento del fetcher invariato

## Fase 6 (v0.2): funzionalita

Si parte solo dopo il tag `v0.1.0` (fine Fase 5). Ordine consigliato:

- [ ] T6.1 NetBIOS node status (UDP 137): nome dell'host e MAC per gli host che
      rispondono; e l'alternativa D alla restrizione di macOS 27 (T4.2-bis).
      Prima T4.5
- [ ] T6.2 mDNS: nomi veri dei dispositivi (oggi il DNS inverso del router da
      `Host-001`, `Host-006`...); verificare il permesso "Rete locale" e il multicast
      su macOS 27. Prima T4.5
- [ ] T6.3 Comandi personalizzati dal menu contestuale (ssh, ping, apri nel browser);
      argomenti sempre separati, mai tramite shell, solo l'IP validato come dato
      variabile. Prima T4.6
- [ ] T6.4 Salvataggio delle larghezze delle colonne (feature `persistence` di
      eframe). Prima T4.7
- [ ] T6.5 Banner HTTPS: serve una libreria TLS; verificare se esiste un backend
      in Rust puro, altrimenti dichiarare il limite nel README. Prima T4.8
- [ ] T6.6 Decisione su T4.2-bis (MAC su macOS 27) con i risultati di T6.1
- [ ] T6.7 Rilevamento completo (priorita del programma: elenco degli host vivi
      il piu completo possibile, per chi verifica gli IP liberi). Parti fatte:
      T6.7a (sonde TCP) e T6.7b (tentativi ripetuti); manca T6.7c (opzioni nelle
      preferenze della GUI, README e SPEC: fatto, T6.7c e documenti del 28/12/2026). Misure del 23/12/2026 su una /24 con
      dispositivi Apple, un PC Windows e una TV: Netward 3-4 host, Angry IP
      Scanner 8. Causa trovata con tcpdump: PC (.22) e TV (.48) scartano ICMP e
      TCP ma rispondono all'ARP (`Reply 192.168.1.22 is-at ...` dopo 21 ms);
      Angry IP Scanner li considera vivi (il suo "ping" e un SYN alla porta 7 con
      ritrasmissioni a 1 s; il primo pacchetto verso un host non ancora risolto
      si perde spesso, da cui i tempi di ~1000 ms). Soluzione: T6.11 (tabella ARP
      come segnale di host presente). `connect` non distingue un IP libero da uno
      che tace (timeout dopo 75 s), il ping di sistema non risponde a quei
      dispositivi, meno thread non cambia i risultati
- [x] T6.7a Rilevamento TCP attivo di default: ping ICMP e sonde TCP su
      `probe_ports` in parallelo (nuovi campi `tcp_probe` e `probe_ports` in
      `ScanConfig`, con default serde per le configurazioni vecchie); opzioni
      CLI `--no-tcp-probe` e `--probe-ports`
- [x] T6.7b Tentativi ripetuti del rilevamento per gli host in standby:
      `retries` (default 2) e `retry_timeout_ms` (default 3000) in `ScanConfig`;
      `PingFetcher` ritenta solo gli host rimasti senza risposta, con finestra
      piu larga per i tentativi extra (misure: iPhone/Watch in standby
      rispondono in modo intermittente con ~2 s di ritardo); opzioni CLI
      `--retries` e `--retry-timeout`
- [x] T6.7c Opzioni di rilevamento degli host nelle preferenze della GUI:
      `tcp_probe`, `probe_ports`, `retries`, `retry_timeout_ms` e `arp_detect`
      in `Preferences` e `Settings`, sezione "Rilevamento degli host" nella
      finestra Preferenze; i file di impostazioni vecchi senza questi campi
      prendono i predefiniti del core
- [ ] T6.8 (spostato nella Fase 7, vedi `docs/I18N.md`) Interfaccia e messaggi anche
      in inglese (scelta in base alla lingua del sistema o a un'opzione); oggi GUI e
      messaggi della CLI sono solo in italiano
- [ ] T6.11 (PRIORITA, vedi T6.7) La tabella ARP come segnale di "host presente":
      un IP con voce completa e un indirizzo occupato anche se ICMP e TCP sono
      scartati (PC Windows, TV, telefoni in standby); e anche il segnale giusto
      per chi cerca gli IP liberi
  - [x] T6.11a `fetchers/arp_table.rs`: parser (BSD `arp -an` con ottetti senza
        zero iniziale e `(incomplete)`, Linux `/proc/net/arp`) e lettura della
        tabella per piattaforma, con test; nessun uso ancora
  - [x] T6.11b Integrazione in `PingFetcher`: dopo ogni tentativo senza risposta
        si controlla la tabella (istantanea condivisa e rinnovata al massimo ogni
        ~500 ms); voce completa = Alive; tabella vuota o illeggibile (macOS 27 senza
        Developer ID) = funzione disattivata senza errori; opzione `arp_detect`
        (default attiva) e `--no-arp`; limite: una voce vecchia puo far risultare
        vivo un host appena scomparso; opzione `--arp-file` (tabella da file, utile
        su macOS 27). Verificato il 23/12/2026 sul /24 di casa con `--arp-file`:
        8 host su 8 (come Angry IP Scanner) contro 4 senza tabella; l'RTT mostrato
        (~1000 ms) e il tempo di riconoscimento, non una latenza vera.
        Rifinitura aperta: la cancellazione non si vede mentre un thread attende il
        mutex della tabella o la sua lettura (al massimo 2 s)
  - [x] T6.11c Tabella condivisa anche nel fetcher MAC (T5.2): prima la tabella
        (anche da `--arp-file`), poi, solo su macOS, il vecchio `arp -n <ip>`; MAC
        anche su Linux (`/proc/net/arp`); parser per Windows (`arp -a`, ottetti
        separati da `-`), non verificabile qui
  - [x] T6.11c-bis Il fetcher vendor usa la stessa risoluzione del MAC del
        fetcher mac (`resolve_mac`: tabella ARP condivisa, anche da
        `--arp-file`), non piu `lookup_mac` (arp -n per singolo IP); cosi la
        colonna Vendor si riempie anche con `--arp-file` o su macOS 27
  - [x] T6.11d Tabella ARP da stdin per macOS 27 (`arp -an | netward ... --arp-file -`):
        fatto in T8.4-bis
- [x] T6.9 Aggiornare eframe/egui: toglie `quick-xml 0.30` dal ramo Linux
      accesskit (accessibilita D-Bus) e permette di rimuovere da `deny.toml`
      le eccezioni RUSTSEC-2026-0194 e RUSTSEC-2026-0195.
      Fatto: eframe/egui/egui_extras da 0.29 a 0.38.1, renderer GLOW
      mantenuto (`default-features = false`, funzioni `glow`,
      `default_fonts`, `x11`, `wayland`, `accesskit`). API sostituite in
      `app.rs`: `App::update` diviso in `logic` (eventi worker e repaint) +
      `ui` (disegno); `TopBottomPanel` -> `Panel` e `CentralPanel::show`
      prendono `&mut Ui` invece di `&Context`; `egui::menu::bar` ->
      `egui::MenuBar::new().ui(...)`; `Ui::close_menu` -> `Ui::close`.
      `quick-xml 0.30` e sparito dall'albero (resta solo 0.41.0): le due
      eccezioni RUSTSEC-2026-0194/0195 sono state rimosse da `deny.toml` e
      `cargo deny check` e verde (advisories, bans, licenses, sources ok).
      Novita licenze: `epaint_default_fonts` 0.38.1 dichiara la stessa
      Ubuntu Font Licence con ID SPDX ufficiale `Ubuntu-font-1.0` (prima
      `LicenseRef-UFL-1.0`): aggiornata l'eccezione in `deny.toml` e la
      lista `accepted` in `about.toml` (modifica autorizzata dall'utente);
      `THIRD-PARTY-LICENSES` rigenerato con il testo UFL al suo posto.
      La GUI non e stata provata a mano: da provare dall'utente.
  - [x] T6.9c clipboard: con eframe 0.38 e `default-features = false` la
        funzione `clipboard` va attivata esplicitamente (altrimenti
        copia/incolla solo interno all'app)
  - [x] T6.9d icona della finestra (Dock) da assets/icon-256.rgba,
        incorporata nel binario
- [ ] T6.10 Windows e Linux: oggi lo sviluppo e le prove sono solo su macOS. La
      CI (`.github/workflows/ci.yml`) compila e prova i tre sistemi: correggere
      cio che fallisce. Punti noti: MAC letto con `/usr/sbin/arp` (solo macOS),
      ping ICMP con socket DGRAM (Linux richiede `ping_group_range`, Windows
      non lo ha in questa forma). Poi workflow di release con i binari
  - [x] T6.10b Due test di `ping.rs` fallivano su Windows (rifiuto di
        connessione alla porta chiusa di 127.0.0.1 che arriva dopo circa 2 s,
        oltre il timeout di 1000 ms): timeout dei test alzato a 5000 ms solo su
        Windows (`REFUSED_TIMEOUT_MS`); nessun cambiamento di comportamento del
        programma. Inoltre `FD_LIMIT_CEILING` (limits.rs) marcata `#[cfg(unix)]`
        per il warning "never used" su piattaforme non Unix. Verificare con la
        CI su Windows; se i due test ancora falliscono, la causa non e il solo
        timeout
  - [x] T6.10c Avviso MAX_OUTPUT_BYTES su Linux: costante con lo stesso cfg
        di run_command
- [x] T6.12 Finestra Esporta: l'estensione del file segue il formato scelto
        (csv/json/txt). `export_extension` e `path_with_format_extension`
        (funzioni pure in `app.rs`): se il percorso ha estensione csv, json o
        txt (senza distinzione di maiuscole) viene sostituita, altrimenti il
        percorso resta invariato; il cambio avviene in `App::set_export_format`,
        chiamato dal menu del formato
- [x] T6.13 Pulsante "Sfoglia..." nella finestra Esporta: apre il dialog di
        sistema per salvare il file (crate `rfd` 0.17.2, MIT; uniche nuove
        dipendenze dirette `rfd` e, transitiva, `pollster`). Feature scelte:
        `default-features = false, features = ["xdg-portal"]` (backend XDG
        Desktop Portal su Linux, non gtk3; `wayland` esclusa perche serve solo
        all'identificazione della finestra genitore, non impostata; `pollster`
        e un executor bloccante minimo, non un runtime async). Punto di
        partenza da `export_path` con la funzione pura `dialog_start` (testata:
        percorso completo, solo nome, vuoto, cartella inesistente); il percorso
        scelto passa da `path_with_format_extension`. La chiamata sincrona
        `save_file()` gira nel thread della UI (consigliato dalla
        documentazione rfd per le app con finestra). La finestra di sistema
        non e stata provata a mano: da provare dall'utente
- [x] T6.14 Su Windows la GUI non apre una finestra di console:
        `#![cfg_attr(all(windows, not(debug_assertions)),
        windows_subsystem = "windows")]` come prima riga di
        `crates/gui/src/main.rs` (solo build release su Windows). Non
        verificabile qui: da provare su Windows
- [x] T6.15 Su Windows nessun processo figlio apre una finestra di console:
        `creation_flags(CREATE_NO_WINDOW)` (0x0800_0000) in `run_command` di
        `fetchers/arp_table.rs`, solo su Windows (la GUI di T6.14 non ha
        console). Gli altri `Command::new` del codice sono solo macOS
        (`fetchers/mac.rs`) o solo test. Non verificabile qui: la verifica
        reale e la CI su Windows
  - [x] T6.15-bis Rimosso l'import inutilizzato `std::os::windows::process::CommandExt`
        da `run_command` di `fetchers/arp_table.rs`: usa il metodo creation_flags
        di tokio, nessun import di CommandExt
- [x] T6.16 Su Windows la concorrenza non e ridotta per un limite di file che
        non esiste: nuova funzione `limits::effective_fd_limit()` (su Unix il
        limite soft attuale o 256; su piattaforme non Unix `u64::MAX`, nessun
        limite da rispettare), usata al posto di
        `current_fd_limit().unwrap_or(256)` in `scanner.rs` (start_scan e test)
        e `cli/run.rs`; su Windows sparisce l'avviso "usa ulimit -n" e la
        concorrenza resta 200. Non verificabile qui: la verifica reale e sul PC
        Windows (nessun avviso di concorrenza ridotta)
- [x] T6.17 Icona nel file netward-gui.exe su Windows: nuovo
        `crates/gui/build.rs` con il crate `winresource` 0.1.34 (MIT), solo
        build-dependency sul target Windows
        (`[target.'cfg(windows)'.build-dependencies]`); incorpora
        `assets/icon.ico` e imposta ProductName e FileDescription a "Netward";
        `cargo:rerun-if-changed` sull'icona; su macOS e Linux il build script
        non fa nulla. `cargo deny check` verde (version_check e toml,
        dipendenze di winresource, entrambe MIT gia ammesse). Non verificabile
        qui: la verifica reale e la CI su Windows e il pacchetto sul PC
        (icona in Esplora risorse)
- [x] T6.18 La GUI mostrava ancora "Concorrenza ridotta da 200 a 27" su
        Windows perche in `app.rs` (start_scan) usava
        `current_fd_limit().unwrap_or(256)` e contava solo
        `config.ports.len()`. Ora usa `limits::effective_fd_limit()` e la
        nuova funzione pura `effective_concurrency` (max tra porte e sonde
        TCP, formula identica a `scanner.rs` e `cli/run.rs`, copiata per non
        toccare l'API del core), con test. Su Windows il limite e illimitato
        (`u64::MAX`) quindi l'avviso non compare piu. Non verificabile qui: la
        verifica reale e sul PC Windows
- [x] T6.19 Identificatore dell'applicazione (app_id) per il dock di Linux:
        `.with_app_id("netward")` sul `ViewportBuilder` in `crates/gui/src/main.rs`
        (API di egui 0.38, campo `ViewportInfo::app_id`); su Linux e il nome della
        classe/app_id che il dock abbina al file netward.desktop. Non verificabile
        qui: il dock di Linux non si puo provare su macOS
- [x] T6.20 Test `ctrl_c_esce_con_codice_130_e_salva_il_file` affidabile su
        Linux: target 127.0.0.0/16 con `--threads 1` (scansione lunga su ogni
        piattaforma, prima su Linux la scansione finiva prima del SIGINT e il
        test falliva con codice 0), attesa di 1000 ms prima del segnale e fino
        a 3 tentativi solo se il processo muore per segnale (codice assente,
        gestore Ctrl-C non ancora installato); asserzioni su 130 e intestazione
        CSV invariate. Verifica reale: CI su Ubuntu

## Fase 7 (v0.3): localizzazione (disegno in `docs/I18N.md`)

Decisioni dell'autore: italiano e inglese al lancio, altre lingue da contributori;
valori del core e file esportati neutri, testi tradotti solo a video; dipendenza
`sys-locale` autorizzata; file TOML incorporati, niente Fluent.

- [x] T7.1 Modulo `netward_core::i18n`: registro delle lingue, `tr`, `tr_args`,
      `set_language`, `languages`, `detect_language` (normalizzazione dei codici,
      `sys-locale`), file `crates/core/locales/en.toml` e `it.toml` con poche chiavi
      di prova; dipendenze `toml` e `sys-locale` in `core`; test (chiavi uguali tra le
      lingue, segnaposto, ripiego sull'inglese)
- [x] T7.2 Valori del core neutri: `(private/random MAC)`, `too many open files`,
      `system resources exhausted` come costanti; `i18n::localize_value`; aggiorna
      core, GUI e CLI che li mostrano e i test; export invariato tranne i valori
- [x] T7.2-bis Test di localizzazione senza stato globale condiviso:
      sovrascrittura per thread in `i18n` (`with_language`, ripristino anche in
      caso di panic); i test di `i18n.rs`, `gui/state.rs` e `cli/output.rs` non
      usano piu `set_language` per cambiare lingua
- [x] T7.3 Errori: `Display` in inglese per `CoreError` e derivati, `i18n::describe_error`
      con chiavi `err_*`
- [x] T7.4 CLI: `--lang`, `NETWARD_LANG`, messaggi, intestazioni e aiuto composto a
      runtime tradotti
- [x] T7.4-bis CLI: `-h`/`--help`, `-V`/`--version` e titoli dell'aiuto
      (Usage, Arguments, Options) tradotti
- [x] T7.5 GUI, parte 1: campo `language` in `Settings`, scelta nelle Preferenze,
      menu e barra superiore
- [x] T7.6 GUI, parte 2: tabella, filtri, finestra di esportazione
- [x] T7.7 GUI, parte 3: Preferenze, messaggi di stato, avvisi
- [x] T7.8 Test che ogni `tr("...")` del codice esiste in `en.toml`
- [x] T7.9 Documentazione per chi contribuisce: `docs/TRANSLATING.md` (inglese) e
      `docs/TRANSLATING-it.md` (italiano) con i passi, le regole dei testi, i limiti
      (errori di clap, font latino/cirillico/greco) e la politica dei `# TODO` per le
      chiavi nuove; sezione "Languages"/"Lingue" nei due README, opzione `--lang` nella
      tabella delle opzioni, testi della GUI aggiornati, marcatore del MAC privato;
      `docs/SPEC.md` aggiornato; commenti di `en.toml` in inglese per i traduttori
- [x] T7.10 Revisione schermata per schermata in entrambe le lingue, note della 0.3
      Riepilogo Fase 7: localizzazione completa in italiano e inglese (modulo
      `i18n` con `tr`/`tr_args`/`with_language`, valori neutri del core, errori
      tradotti, CLI con `--lang`/`NETWARD_LANG`, GUI, test di coerenza delle
      chiavi, guida per i traduttori); chiavi di prova `i18n_selftest_*`
      rimosse in T7.10

## Fase 8: pulizia tecnica e test indipendenti dalla VPN (completata 2026-12-31)

Motivo: per provare Windows e Linux nelle VM serve la VPN, e con la VPN attiva 6 test
di `fetchers/ping.rs` falliscono (l'indirizzo non instradabile 192.0.2.1 viene
instradato nella VPN e risponde).

- [x] T8.1 Indagine (report approvato): 9 test di `ping.rs` usano 192.0.2.1 aspettandosi
      Dead (+1 che lo usa per sbaglio, riga 632); altri con 192.0.2.1: `ports.rs`,
      `mac.rs`, `vendor.rs`. Scelta: sonda iniettabile interna (`pub(crate)`, senza
      toccare l'API congelata) e niente indirizzi "silenziosi" (non esistono in locale)
- [x] T8.2 `ping.rs`: sonda iniettabile (trait interno `HostProbe`); i 10 test con
      192.0.2.1 usano sonde finte; un solo test reale `#[ignore]`
- [x] T8.3 `ports.rs` (connettore iniettabile `PortConnector`), `mac.rs`, `vendor.rs`
      senza 192.0.2.1. Misura delle soglie temporali (30 esecuzioni x 12 test, a riposo e
      con 18 core saturi): 0 fallimenti, margine minimo circa 16x, nessuna modifica.
      Resta tenuto d'occhio solo `ctrl_c_esce_con_codice_130...` (dipende dalla velocita
      della macchina, vedi T6.20): se la CI lo fa fallire di nuovo, intervenire con i dati
- [x] T8.4 Tabella ARP, solo `arp_table.rs`: la cancellazione si vede anche mentre si
      attende il mutex della tabella e durante la lettura (prima fino a 2 s non
      osservati); lettore iniettabile per testarlo senza il sistema
- [x] T8.4-bis `--arp-file -`: tabella ARP da stdin (`arp -an | netward ... --arp-file -`),
      per macOS 27 (T6.11d); campo `arp_text` in `ScanConfig` (non serializzato), lettura
      sincrona prima della scansione, massimo 1 MiB
- [x] T8.4-ter Errori di `--arp-file -` con uscita 1 come le altre validazioni (rimuovere
      `InvalidArgumentError` e la modifica a `main.rs`)
- [x] T8.5 CI: `checkout@v5` e cache gia presenti; aggiunti permessi minimi (`contents:
      read`), `concurrency` con cancellazione dei run vecchi, `--locked`, timeout e un
      job `lint` (fmt + clippy `-D warnings`). Verificata verde su 4 job (2026-12-31)

## Fase 9: aspetto e miglioramenti della GUI

Obiettivo primario (autore, 2026-12-31): migliorare l'aspetto della GUI. Oggi e il tema
predefinito di egui, senza nessuna personalizzazione: campi e pulsanti essenziali, poco
spazio tra gli elementi. Si vuole un'interfaccia piu bella, accattivante e tecnologica.
Le bozze grafiche (tre look) sono nella canvas "Netward GUI: look options".

- [x] T9.1 Look scelto (2026-12-31): due temi, scuro e chiaro, con i colori dell'icona
      (sfondo blu-petrolio, accento verde acqua `#2EE6C4`); selezione "Tema: Automatico /
      Scuro / Chiaro" nelle Preferenze (Automatico segue il sistema). Font: Inter (testo) e
      JetBrains Mono (IP, MAC, porte, banner). Palette:
      scuro  bg #07131C, barre #0A1A26, scheda #0E2231, campo #08151F, intestazione #0B1C29,
             bordo #1B3B4F, testo #E4F1F2, attenuato #8FB0BA, host dead #7396A1,
             accento #2EE6C4 (testo sull'accento #03221D), vivo #3DE0A8, avviso #FBBF24,
             stop #FF8A80, sfumatura barra 90deg #14A08C > #2EE6C4 > #7CF5DE
      chiaro bg #EAF3F4, barre e schede #FFFFFF, campo #F1F7F8, intestazione #F0F6F7,
             bordo #D3E2E5, testo #0F2430, attenuato #4F6B77, host dead #5F7884,
             accento #087868 (testo sull'accento #FFFFFF), vivo #0B7A5A, avviso #B45309,
             stop #C62828, sfumatura barra 90deg #087868 > #22C3A8
      Le bozze sono nella canvas "Netward GUI: look options"
- [x] T9.2a Preferenze con due schede (selettore in alto, sempre visibile): "Applicazione"
      (lingua; in seguito tema e altre preferenze dell'app) e "Scansione" (timeout, thread,
      porte, rilevamento, tentativi extra, tabella ARP). Applica/Annulla valgono per entrambe;
      la scheda scelta si ricorda solo durante la sessione. Il campo "Porte di rilevamento"
      non deve essere troncato
- [x] T9.2b Modulo `theme` nella GUI: colori, raggi, ombre, spaziature (`Style`/`Visuals`),
      font incorporati (`assets/fonts/`, gia nel repository: Inter Regular/SemiBold e
      JetBrains Mono Regular, sottoinsieme OFL; licenze in `licenses/`), applicati a ogni
      avvio; tema Automatico/Scuro/Chiaro (campo `theme` nelle impostazioni, selettore nella
      scheda "Applicazione"); nessuna nuova dipendenza
- [x] T9.3 Barre e controlli (fatto, con ritocco T9.3c) (nuovo modulo `widgets.rs` per i componenti disegnati a mano):
      etichette piccole sopra i campi IP (carattere a spaziatura fissa); Start in evidenza
      (pieno, colore accento) e Stop secondario (contorno, colore errore); barra di
      avanzamento sottile (6 pt, angoli arrotondati, riempimento con sfumatura) con
      percentuale e conteggio a destra, al posto di `ProgressBar`; interruttore al posto
      della casella "Solo host vivi"; campo di ricerca con testo suggerimento invece
      dell'etichetta "Cerca:". Solo aspetto: nessuna logica nuova
- [x] T9.3b Gravita dei messaggi di stato (fatto) (info, avviso, errore) con pallino colorato nella
      barra di stato: oggi `status_message` e una stringa unica, dello stesso colore per
      tutti (errore), scritta in una quindicina di punti e unita quando ce ne sono piu di
      uno (vince la gravita maggiore). Avviso: concorrenza ridotta; info: esportazione
      riuscita; errore: il resto
- [x] T9.4a Celle su una riga con "..." e tooltip solo se troncate (fatto)
- [x] T9.4b Tabella (fatto in passi A, B, C0, C, D, D2, E; accento chiaro #087868): righe piu alte (circa 30 pt) e intestazione (circa 36 pt) con sfondo
      proprio, testo piccolo in maiuscolo e attenuato, colonna ordinata in colore accento con
      freccia (U+25B2/U+25BC, presenti nei font incorporati); stato come "pillola" con
      punto colorato (vivo/morto/errore); IP, RTT, porte, MAC e banner a spaziatura fissa;
      tabella dentro una scheda con bordo e angoli arrotondati; linee verticali tra le
      colonne molto piu leggere; l'etichetta italiana della colonna "Ip" diventa "IP"
      (l'identificatore stabile `name()` NON cambia)
- [x] T9.5 Finestre Preferenze ed Esporta (fatto in passi A, B, B2, C) con lo stesso stile: campi numerici tutti della
      stessa larghezza, titolo di sezione vero per "Rilevamento degli host", Applica come
      pulsante principale e Annulla secondario, campo "Porte di rilevamento" abbastanza
      largo da non tagliare i valori predefiniti (finestra circa 520 pt), finestra non
      comprimibile; suggerimenti (hint) leggibili
- [ ] T9.10 (opzionale, a rischio) Barra del titolo integrata su macOS (contenuto a tutta
      finestra e titolo trasparente) con lo spazio per i tre pulsanti del sistema; Windows
      e Linux restano con la barra nativa. Da fare solo se il resto e a posto
- [x] T9.5-D Finestre Preferenze ed Esporta modali (fatto in passi D1, D2, D3, D3b, D3c, E):
      `egui::Modal` (sfondo oscurato), titolo come intestazione interna con linea sotto;
      Preferenze: Esc annulla, clic sullo sfondo ignorato (non si perde la bozza), stessa
      misura su ogni scheda, spazio per l'errore sempre riservato (3 righe), altezza legata
      a quella della finestra con area scorrevole quando e bassa; Esporta: Esc, sfondo e
      Annulla chiudono senza esportare, menu abilitato solo a scansione finita (E)
- [ ] T9.5-F Errori dei campi porte nelle Preferenze: arrivano dal core in stile CLI (minuscolo,
      senza punto, senza dire di quale campo: es. "stringa porte vuota"). Nelle Preferenze
      vanno inseriti in una frase che nomina il campo: chiavi `gui_prefs_err_ports` e
      `gui_prefs_err_probe_ports` (segnaposto `{detail}`), gia nei file it/en
- [x] T9.6 Memorizzare dimensione e stato massimizzato della finestra nel file delle
      impostazioni e ripristinarli all'avvio; verificare che la dimensione entri nello
      schermo (altrimenti ridurla), con una dimensione minima; senza nuove dipendenze (non
      usare la funzione `persistence` di eframe). La POSIZIONE non si salva: egui non espone
      dove sono i monitor, quindi non si puo sapere se una posizione salvata e ancora
      visibile (schermo scollegato); la sceglie il sistema operativo
- [x] T9.7 Larghezze delle colonne ricordate tra le sessioni (vedi T6.4). Fatto in passi A, B, C1,
      C2, C3, C3b: sezione `[column_widths]` nel file delle impostazioni (chiave =
      `Column::name()`), si salvano solo le colonne diverse dal predefinito (oltre 0,5 pt),
      l'ultima colonna (`remainder`) non si salva; misura da `TableBody::widths()`
      (NON dal rettangolo dell'intestazione, che e la larghezza del testo)
- [x] T9.8 Ordinamento predefinito con gli host vivi in cima; filtro "solo vivi" ben visibile
- [x] T9.9 macOS 27: MAC e Vendor vuoti per tutti gli host vivi. Decisione dell'utente
      (2027-01-01): avviso + campo "File tabella ARP" nelle Preferenze. Fatto in passi:
      A (dati: `Preferences.arp_file_text`, `Settings.arp_file`, `ScanConfig.arp_file`),
      B1 (`validate_arp_file`), B2 (riga con Sfoglia nella scheda Scansione), B3 (altezza
      predefinita della finestra 700 + test di coerenza), C1/C2 (avviso a fine scansione,
      solo macOS, solo senza file ARP e con host vivi senza MAC), D (doppio tooltip sulla
      barra di stato: `egui` mostra gia il testo completo se troncato), E (`~` espanso nel
      percorso del file ARP)
      - nota: `it.toml` e tutto ASCII (niente accenti): vedi T5.5c
      - ritocco possibile: barra di scorrimento delle Preferenze sempre visibile quando serve
        (su macOS e a scomparsa e una riga sotto il bordo non si nota)

## Fase 10: nuove funzionalita

- [ ] T10.1 NetBIOS node status (UDP 137), vedi T6.1
- [ ] T10.2 mDNS: nomi dei dispositivi, vedi T6.2
- [ ] T10.3 Comandi personalizzati su un host (ssh, ping, apri nel browser), vedi T6.3
- [ ] T10.4 Banner HTTPS, vedi T6.5

## Fase 11: apertura ai contributi (da fare a codice stabile, prima dell'invito)

Decisione dell'autore (2026-12-28): codice e documentazione per sviluppatori in inglese.
Dal 2026-12-28 vale la regola in `AGENTS.md` sezione 6 per tutto il codice NUOVO; qui si
traduce quello esistente, in un solo passaggio dopo le Fasi 9 e 10.

- [ ] T11.1 Script `scripts/check_comments_only.sh` (o un test): confronta il codice Rust
      SENZA commenti prima e dopo una traduzione e fallisce se cambia qualcosa oltre ai
      commenti e ai messaggi di `debug!`/`tracing` (verifica che una traduzione non cambi il
      comportamento)
- [ ] T11.2 Traduzione dei commenti e dei commenti di documentazione, crate per crate
      (core, cli, gui), file per file, con T11.1 verde a ogni passo; messaggi di
      `debug!`/`tracing` in inglese
- [ ] T11.3 `docs/SPEC.md` in inglese; nuovi compiti di `TASKS.md` in inglese da qui in
      avanti (la storia resta in italiano)
- [ ] T11.4 `CONTRIBUTING.md` in inglese: come compilare, `make check`, regole del progetto,
      come proporre una modifica; collegamento da entrambi i README
- [ ] T11.5 Valutare la traduzione di `AGENTS.md` (per chi usa assistenti AI) e dei nomi dei
      test esistenti, solo se un contributore lo chiede

