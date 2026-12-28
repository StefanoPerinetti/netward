# Tradurre Netward

**Italiano** | [English](TRANSLATING.md)

Netward è disponibile in **inglese** e **italiano**. Una traduzione è un solo file di testo e non serve conoscere Rust per scriverla. Questa guida spiega come.

## Che cosa serve

- Un account GitHub (per inviare la traduzione), oppure solo un editor di testo e una e-mail al manutentore.
- Un editor che salvi in UTF-8 (va bene qualunque editor moderno).
- Facoltativo: Rust, se vuoi provare la traduzione sul tuo computer prima di inviarla (vedi [Provarla](#provarla)).

## Passi

1. **Scegli il codice della lingua**: il codice ISO 639-1 di due lettere minuscole (`fr`, `de`, `es`, `pt`...). Per una variante regionale aggiungi la regione, per esempio `pt-br`.
2. **Copia il file di riferimento.** I testi inglesi sono in `crates/core/locales/en.toml`. Copialo in `crates/core/locales/<codice>.toml` (per esempio `fr.toml`).
   Su GitHub puoi fare tutto dalla pagina web: apri `en.toml`, copia il testo, poi **Add file > Create new file** nella stessa cartella.
3. **Traduci i testi**, solo ciò che sta tra le virgolette:

   ```toml
   gui_menu_file = "File"                     # chiave = "testo": traduci il testo
   cli_summary_alive = "Alive hosts: {alive} of {total} scanned in {seconds}s"
   ```

4. **Aggiungi la lingua all'elenco.** Apri `crates/core/src/i18n.rs`, trova `LOCALES` e aggiungi una riga con il codice, il nome della lingua **scritto in quella lingua** e il file:

   ```rust
   ("fr", "Français", include_str!("../locales/fr.toml")),
   ```

   Se preferisci non toccare Rust, invia solo il file `.toml` e scrivilo nel messaggio: la riga la aggiunge il manutentore.
5. **Invia**: apri una richiesta di modifica (pull request) oppure una segnalazione (issue) con il file allegato.

## Regole per i testi

- **Lascia le chiavi** (la parte prima di `=`) esattamente come sono. Il file deve contenere **le stesse chiavi di `en.toml`**: né mancanti né in più. I test automatici lo controllano.
- **Lascia ogni segnaposto** scritto tra parentesi graffe (`{count}`, `{path}`, `{detail}`...) esattamente com'è, e usali tutti. Puoi spostarli dove serve alla tua grammatica, ma non rinominarli né toglierli.
- **Niente forme plurali.** I messaggi sono scritti in modo che valgano per qualunque numero ("Host trovati: {count}"). Non aggiungere varianti "1 host / 2 host".
- **Testi brevi.** Pulsanti ed etichette hanno poco spazio: tienili lunghi più o meno come quelli inglesi. Le voci di menu che finiscono con `...` mantengono i tre puntini.
- **I termini tecnici restano** quando sono l'uso comune nella tua lingua: IP, MAC, ARP, ICMP, TCP, DNS, CSV, JSON, TXT, Vendor, Banner, Hostname. Per cose come "File", "Preferenze" o "Sfoglia" usa le parole del tuo sistema operativo.
- **Non si traducono**: i nomi delle opzioni (`--threads`), i nomi dei file, l'intestazione del CSV, le chiavi del JSON, `csv/json/txt`. Comunque non sono nel file.
- **Virgolette e caratteri speciali.** I testi sono stringhe TOML: per una virgoletta doppia scrivi `\"`, per una barra rovesciata `\\`. Un apostrofo o una lettera accentata non richiedono nulla.
- **Sii coerente.** Scegli una parola per "host", una per "vivo/morto", e usala dappertutto.

### Che cosa non viene tradotto (limiti noti)

- I messaggi di errore dell'analisi degli argomenti da riga di comando (per esempio "unexpected argument") sono sempre in inglese.
- I messaggi tecnici di registro per gli sviluppatori non si traducono.
- L'interfaccia grafica incorpora i font per gli alfabeti **latino, cirillico e greco**. Cinese, giapponese, coreano, arabo, ebraico, thai, hindi e simili richiedono il caricamento di un font di sistema, non ancora realizzato: apri una segnalazione se vuoi occuparti di una di queste lingue.
- I file esportati (CSV, JSON, TXT) sono uguali in ogni lingua, di proposito.

## Provarla

Con Rust installato:

```bash
cargo test -p netward-core            # controlla che il file sia completo e che i segnaposto coincidano
cargo run -p netward-gui              # interfaccia grafica; scegli la lingua in Strumenti > Preferenze
cargo run -p netward-cli -- --lang fr 192.168.1.0/24 --help    # riga di comando
```

Anche `NETWARD_LANG=fr` forza la lingua. Controlla le schermate più importanti: la finestra principale con una scansione in corso, **Strumenti > Preferenze**, **File > Esporta...** e l'output di `--help`. Cerca i testi tagliati.

Senza Rust, gli stessi test girano da soli sulla tua richiesta di modifica, e il manutentore può compilare il programma per mostrartelo.

## Quando cambia il testo inglese

Quando si aggiunge un testo nuovo al programma, il manutentore aggiunge la chiave nuova a **tutti** i file delle lingue, con il testo inglese e un commento `# TODO` sopra. Cerca `TODO` nel tuo file per trovare ciò che resta da tradurre. Finché un testo non è tradotto, l'interfaccia mostra semplicemente quello inglese. Se cambia il significato di un testo esistente, segnalalo nella richiesta di modifica.

## Revisione e crediti

La revisione di un altro madrelingua è sempre benvenuta: apri una segnalazione o una richiesta di modifica con le tue osservazioni. I traduttori sono citati nelle note di rilascio.
