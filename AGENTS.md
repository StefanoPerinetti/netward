# AGENTS.md: regole per l'AI

Progetto: RustScan-IP, scanner di rete in Rust (workspace: core, cli, gui).
Leggi sempre docs/SPEC.md e docs/TASKS.md prima di iniziare.

## Regole obbligatorie
1. Lavora su UN solo task per volta, come descritto nel prompt.
2. Modifica solo i file elencati nel task.
3. NON modificare mai trait e tipi in crates/core/src/config.rs, result.rs, fetcher.rs
   senza approvazione esplicita dell'utente. Se pensi serva, fermati e chiedi.
4. Nessuna nuova dipendenza oltre a quelle gia in Cargo.toml.
5. Vietati unwrap() ed expect() fuori dai test. Usa Result e CoreError.
6. Vietato unsafe, salvo in crates/core/src/fetchers/mac.rs.
7. Codice async con tokio. Operazioni bloccanti solo dentro spawn_blocking.
8. Ogni funzione pubblica ha un doc comment (///) e almeno un test.
9. Scrivi PRIMA i test dal criterio di accettazione, POI l'implementazione.
10. Prima di dichiarare finito esegui `make check`. Se fallisce, correggi.
    Dopo 5 tentativi falliti fermati e riporta l'errore completo.
11. Se non conosci con certezza l'API di un crate, dillo: non inventarla.
12. Nella Fase 2 puoi modificare solo crates/cli/**. Il crate core e congelato:
    se serve un cambio in core, fermati e chiedi.
13. Output utile (tabella, risultati) su stdout; barra di avanzamento, log ed errori su stderr.
14. Prima di `make check` esegui sempre `make fix` (formatta il codice).stderr.
15. Nella Fase 3 puoi modificare solo crates/gui/**. core e cli sono congelati.
16. state.rs non importa egui/eframe: solo logica pura e testabile.
17. update() non deve mai bloccare: niente sleep, niente recv bloccante, niente I/O di rete.
18. Usa solo API di egui/eframe presenti nella versione in Cargo.toml. Se non sei
    sicuro di una firma, dillo e chiedi un esempio: non inventarla.
## Stile
- Preferisci tipi posseduti e Arc a riferimenti con lifetime espliciti.
- Funzioni brevi (max ~40 righe). Nomi in inglese, commenti e doc in italiano.
- Log con tracing (debug!/info!/warn!), mai println! nel crate core.
- Niente macro procedurali personalizzate, niente trait generici complessi.

## Formato della risposta finale
1. Elenco dei file modificati.
2. Output di `make check` (ultime righe).
3. Eventuali dubbi o assunzioni fatte.