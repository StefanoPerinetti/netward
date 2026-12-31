# AGENTS.md: regole per l'AI

Progetto: Netward, scanner di rete in Rust.
Workspace: crates/core (libreria), crates/cli (riga di comando), crates/gui (egui).
Prima di iniziare leggi docs/SPEC.md e docs/TASKS.md.

## 1. Regole generali (sempre valide)

1. Lavora su UN solo task per volta, come descritto nel prompt.
2. Modifica solo i file elencati nel task.
3. Interfacce congelate: NON cambiare firme, campi o varianti gia esistenti in
   crates/core/src/{config,result,fetcher}.rs ne le funzioni pubbliche gia
   presenti. Aggiungere elementi nuovi e consentito solo se il task lo dice
   esplicitamente. Se pensi serva altro, fermati e chiedi.
4. Nessuna nuova dipendenza: le aggiunge l'utente in Cargo.toml.
5. Vietati unwrap() ed expect() fuori dai test. Usa Result e CoreError.
6. Vietato unsafe, ovunque. Se pensi che serva, fermati e chiedi.
7. Codice async con tokio. Mai operazioni bloccanti nel runtime (usa spawn_blocking).
8. Ogni funzione pubblica ha un doc comment (///) e almeno un test.
9. Scrivi PRIMA i test dal criterio di accettazione, POI l'implementazione.
10. Prima di `make check` esegui sempre `make fix` (formatta il codice).
11. Un task e finito solo quando `make fix && make check` e verde. Riporta le
    ultime righe REALI dell'output. Non scrivere "verificato per logica": se non
    hai potuto eseguire un comando, dillo.
12. Se `make check` fallisce, correggi. Dopo 5 tentativi falliti fermati e
    riporta l'errore completo.
13. Se non conosci con certezza l'API di un crate, dillo: non inventarla.
14. Non cancellare ne indebolire test esistenti per farli passare.
15. Se un file indicato come "nuovo" nel task esiste gia, oppure se un file non
    consentito deve cambiare perche il task compili, FERMATI e spiega il
    conflitto: non sovrascrivere e non aggirare con attributi come allow(...).

## 2. Cosa si puo modificare, per fase

- Fase 1 (core): solo crates/core.
- Fase 2 (CLI): solo crates/cli. core e congelato.
- Fase 3 (GUI): solo crates/gui. core e cli sono congelati.
- Fase 4: solo i file indicati dal prompt del task, anche in piu crate.
  I tipi congelati restano tali: i nuovi dati arrivano da nuovi fetcher in
  crates/core/src/fetchers/ (il trait Fetcher non cambia).

## 3. Regole core e CLI

- Log con tracing (debug!/info!/warn!), mai println! nel crate core.
- CLI: output utile (tabella, risultati) su stdout; barra di avanzamento, log
  ed errori su stderr.
- Codici di uscita CLI: 0 ok, 1 errore, 2 argomenti non validi, 130 interrotto con Ctrl-C.

## 4. Regole GUI

- state.rs non importa egui/eframe: solo logica pura e testabile.
- app.rs disegna soltanto: niente logica di filtro, ordinamento, validazione o I/O.
- update() non deve mai bloccare: niente sleep, recv bloccanti, rete, disco pesante.
- Usa solo API di egui/eframe/egui_extras della versione in Cargo.toml (0.38.1; versione esatta in Cargo.lock).
  Se non sei sicuro di una firma, chiedi un esempio.
- Importa egui_extras::Column come TableColumn (esiste gia state::Column).

## 5. Regole Fase 4 (fetcher, dati di rete, file)

- Comandi di sistema: tokio::process::Command con percorso assoluto (es.
  /usr/sbin/arp) e argomenti separati. Mai `sh -c`, mai stringhe concatenate con
  dati di rete. Sempre con timeout e kill_on_drop(true). Leggi al massimo 64 KB
  di output. Eccezione: la lettura dell'intera tabella ARP (`arp -an`,
  fetchers/arp_table.rs) accetta fino a 1 MiB, perche su una rete grande la
  tabella supera 64 KB; il limite resta comunque rigoroso.
- I dati dalla rete (banner, hostname, header HTTP) sono NON FIDATI: lunghezza
  massima, nessun carattere di controllo, mai usati per costruire comandi o percorsi.
- Un fetcher non va mai in panic: errore = FetchValue::Error(testo breve), dato
  assente = FetchValue::NotAvailable. Rispetta sempre ctx.cancel e
  ctx.config.timeout_ms.
- Le funzioni di parsing sono pure (input &str o &[u8], output tipi semplici) e
  si testano con esempi fissi.
- Dati incorporati con include_str!. Nessun accesso a Internet a runtime oltre
  alla scansione.
- File utente (preferenze): scrivi su un file temporaneo e rinominalo. Un file
  mancante o corrotto non blocca mai l'avvio: si usano i valori predefiniti e si
  mostra un messaggio.

## 6. Stile

- Preferisci tipi posseduti e Arc a riferimenti con lifetime espliciti.
- Funzioni brevi (max ~40 righe).
- **Lingua del codice (dal 2026-12-28):** nomi, commenti, commenti di documentazione (`///`),
  messaggi di log (`debug!`, `tracing`) e nomi dei NUOVI test si scrivono in **inglese**,
  anche nei file dove ci sono ancora commenti in italiano (la traduzione di quelli esistenti
  e la Fase 11 di `docs/TASKS.md`: non tradurli se non e il compito). Non mescolare nella
  stessa frase. I testi mostrati all'utente NON stanno nel codice: vanno in
  `crates/core/locales/*.toml` (vedi `docs/I18N.md`).
- La lingua della conversazione con l'utente (report, domande) resta l'italiano.
- **Messaggi di commit (dal 2026-12-31):** in **inglese**, riga di oggetto breve (max ~72
  caratteri) con il codice del task (per esempio `T8.4: ...`). I commit gia fatti non si
  riscrivono.
- Niente macro procedurali personalizzate, niente trait generici complessi.

## 7. Formato della risposta finale

1. Elenco dei file modificati.
2. Ultime righe reali di `make fix && make check`.
3. Eventuali dubbi o assunzioni fatte.
