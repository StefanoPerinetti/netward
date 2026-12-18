# TASKS

Un task per volta, un commit per task. Un task e finito solo con
`make fix && make check` verde. I prompt sono nel documento del progetto
(sezioni 7, 10, 11 e 12).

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

- [ ] T4.S1 Sostituire `AGENTS.md` e `docs/SPEC.md` con le versioni nuove
- [ ] T4.S2 Aggiungere `serde` e `toml` a `crates/gui/Cargo.toml`
- [ ] T4.S3 Scaricare il registro OUI dell'IEEE e generare
      `crates/core/data/oui.tsv` con `scripts/make_oui.py`
- [ ] T4.S4 `make fix && make check` e commit

Task per il modello:

- [x] T4.0 Registro dei fetcher: `default_fetchers()` in `core`, usato da CLI e GUI
- [ ] T4.1 Preferenze su file TOML (`settings.rs`, scrittura atomica)
- [ ] T4.2 `fetchers/mac.rs`: MAC da `arp -n` (macOS)
- [ ] T4.3 `fetchers/vendor.rs`: vendor dal database OUI
      (dipende da T4.2 e da T4.S3)
- [ ] T4.4 `fetchers/banner.rs`: banner dei servizi e web server (solo HTTP)
- [ ] T4.4b Colonne MAC, Vendor e Banner in export, CLI e GUI
      (dipende da T4.2, T4.3 e T4.4; modifica interfacce congelate con
      approvazione esplicita)

Verifica finale della fase e tag `fase-4`.

## Fase 4 bis: da pianificare

- [ ] T4.5 mDNS e NetBIOS per i nomi degli host (protocolli UDP)
- [ ] T4.6 Comandi personalizzati dal menu contestuale (ssh, ping, apri nel browser);
      argomenti sempre separati, mai tramite shell
- [ ] T4.7 Salvataggio delle larghezze delle colonne (feature `persistence` di eframe)
- [ ] T4.8 Banner HTTPS (richiede una libreria TLS)

## Fase 5: rifinitura

- [ ] T5.1 Profilo di prestazioni su una /16 e gestione del limite di file
      aperti su macOS (`ulimit -n`)
- [ ] T5.2 Cache ARP condivisa tra `MacFetcher` e `VendorFetcher`
      (una sola lettura per scansione)
- [ ] T5.3 Spostare in `core` il parsing delle porte, oggi duplicato in `cli` e `gui`
- [ ] T5.4 Tolleranza agli errori: messaggi chiari, nessun panic con input anomali
- [ ] T5.5 Documentazione (README, uso, limiti) e licenza
- [ ] T5.6 Bundle `.app` per macOS
- [ ] T5.7 Rimozione di tutti i `#![allow(...)]` residui e controllo finale con
      `grep -rn "unwrap()\|unsafe" crates`
