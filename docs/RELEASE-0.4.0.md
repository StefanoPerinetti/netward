# Release Notes — Netward v0.4.0

**Data di rilascio / Release Date:** (da completare alla pubblicazione / fill in when publishing)

---

## Italiano

### Novità

* **Interfaccia grafica ridisegnata.** Due temi, scuro e chiaro, con i colori dell'icona; la scelta è in **Strumenti > Preferenze > Applicazione** (anche "automatico", che segue il sistema). Font incorporati (Inter per i testi, JetBrains Mono per i dati), uguali su macOS, Windows e Linux.
* **Tabella dei risultati più leggibile.** Righe più alte, intestazione con colonna ordinata evidenziata e freccia, stato come "pillola" colorata (vivo, morto, errore), testo su una sola riga con "…" e suggerimento completo al passaggio del mouse, righe alternate, tabella dentro una scheda con bordo. Per impostazione predefinita gli host vivi compaiono in cima, poi per indirizzo IP.
* **Controlli nuovi:** interruttore "Solo host vivi", barra di avanzamento sottile con percentuale e conteggio, pulsanti Avvia e Ferma allineati ai campi IP.
* **Barra di stato con gravità:** informazione, avviso o errore, con un pallino colorato; i messaggi lunghi si accorciano con "…" e si leggono per intero passando il mouse.
* **Preferenze ed Esporta come finestre modali** (lo sfondo si oscura e la finestra principale non è utilizzabile). Preferenze ha due schede, **Scansione** (aperta per prima) e **Applicazione**, sempre della stessa misura; **Esc** annulla; un clic fuori non chiude, così non perdi le modifiche. Nelle Preferenze gli errori compaiono sempre nello stesso spazio, senza spostare i pulsanti.
* **Esporta** si abilita solo a scansione finita (o fermata) e con almeno una riga.
* **La finestra ricorda dimensione e stato massimizzato**, e **le larghezze delle colonne** che hai trascinato, tra una sessione e l'altra. L'altezza predefinita della finestra passa a 700 pt.
* **macOS 27, dalla GUI:** nuovo campo **File tabella ARP** nelle Preferenze (scheda Scansione) con pulsante **Sfoglia…**. Se a fine scansione ci sono host vivi senza nessun MAC (su macOS), la barra di stato ti avvisa e ti dice come fare: `arp -an > ~/arp.txt` in Terminale e poi scegli quel file nelle Preferenze. Il percorso può iniziare con `~/`.
* **Riga di comando:** `--arp-file -` legge la tabella ARP dallo standard input, per esempio `arp -an | netward ... --arp-file -` (utile su macOS 27). La cancellazione (Ctrl-C) ora si vede anche mentre si attende la lettura della tabella ARP.

### Cambiamenti da conoscere

* Il file delle impostazioni della GUI ha nuovi campi: `theme`, `window_width`, `window_height`, `window_maximized`, `arp_file` e la sezione `[column_widths]`. I file delle versioni precedenti continuano a funzionare. Se lo modifichi a mano, le voci semplici vanno **sopra** la sezione `[column_widths]`.
* Nelle Preferenze la scheda **Scansione** ora viene prima di **Applicazione**.
* L'etichetta italiana della colonna "Ip" diventa "IP" (il nome interno della colonna non cambia, quindi gli export restano uguali).

### Correzioni e lavoro interno

* Test di ping, porte, MAC e Vendor indipendenti dalla rete; CI con permessi minimi, controllo di formattazione e lint, e un test delle porte reso stabile.
* La lettura delle larghezze delle colonne e la gestione dei messaggi di stato sono coperte da test automatici.

### Limiti noti

* Lingue disponibili: italiano e inglese. Le altre dipendono dai contributi.
* **macOS 27:** Apple limita la lettura della tabella ARP ai programmi con un'identità riconosciuta. Dalla GUI si risolve con il campo *File tabella ARP* (vedi sopra); dalla riga di comando con `--arp-file`. Su macOS 26, Windows e Linux funziona senza interventi.
* **Firma:** i programmi non sono firmati. Su Windows SmartScreen chiede conferma; su macOS l'app è firmata solo *ad-hoc* (tasto destro > Apri, oppure `xattr -cr Netward.app`).
* **macOS:** solo Apple silicon (arm64). **Linux:** pacchetto compilato su Ubuntu 22.04 (glibc 2.35 o più recente).
* I nuovi temi, i font e le finestre modali sono stati provati soprattutto su macOS (Apple silicon); su Windows e Linux l'aspetto non è stato verificato a occhio con la stessa cura.

---

## English

### What's new

* **Redesigned graphical interface.** Two themes, dark and light, using the icon colours; choose in **Tools > Preferences > Application** (also "automatic", which follows the system). Embedded fonts (Inter for text, JetBrains Mono for data), identical on macOS, Windows and Linux.
* **A more readable results table.** Taller rows, a header with the sorted column highlighted and an arrow, the status as a coloured "pill" (alive, dead, error), single-line text with "…" and the full text as a tooltip on hover, alternating rows, and the table inside a bordered card. By default alive hosts are listed first, then by IP address.
* **New controls:** the "Only alive hosts" switch, a thin progress bar with percentage and count, and Start and Stop buttons aligned with the IP fields.
* **Status bar with severity:** information, warning or error, with a coloured dot; long messages are shortened with "…" and can be read in full on hover.
* **Preferences and Export are now modal dialogs** (the background is dimmed and the main window cannot be used). Preferences has two tabs, **Scanning** (opened first) and **Application**, always the same size; **Esc** cancels; a click outside does not close it, so you do not lose your changes. In Preferences errors always appear in the same reserved space, without moving the buttons.
* **Export** is enabled only when the scan has finished (or was stopped) and there is at least one row.
* **The window remembers its size and maximized state**, and **the column widths** you dragged, between sessions. The default window height is now 700 pt.
* **macOS 27, from the GUI:** a new **ARP table file** field in Preferences (Scanning tab) with a **Browse…** button. If, at the end of a scan on macOS, there are alive hosts but no MAC at all, the status bar warns you and tells you what to do: `arp -an > ~/arp.txt` in Terminal, then pick that file in Preferences. The path may start with `~/`.
* **Command line:** `--arp-file -` reads the ARP table from standard input, for example `arp -an | netward ... --arp-file -` (useful on macOS 27). Cancelling (Ctrl-C) is now also seen while waiting for the ARP table to be read.

### Changes you should know about

* The GUI settings file has new fields: `theme`, `window_width`, `window_height`, `window_maximized`, `arp_file` and the `[column_widths]` section. Files from earlier versions keep working. If you edit it by hand, plain entries must go **above** the `[column_widths]` section.
* In Preferences the **Scanning** tab now comes before **Application**.
* The Italian label of the "Ip" column becomes "IP" (the internal column name does not change, so exports stay the same).

### Fixes and internal work

* Ping, port, MAC and Vendor tests no longer depend on the network; CI with least-privilege permissions, a format and lint job, and a stabilised ports test.
* Reading the column widths and handling status messages are covered by automated tests.

### Known limitations

* Available languages: Italian and English; others depend on contributions.
* **macOS 27:** Apple restricts reading the ARP table to programs with a recognised identity. From the GUI this is solved with the *ARP table file* field (see above); from the command line with `--arp-file`. On macOS 26, Windows and Linux it works with no extra steps.
* **Signing:** the programs are not signed. On Windows SmartScreen asks for confirmation; on macOS the app is only *ad-hoc* signed (right-click > Open, or `xattr -cr Netward.app`).
* **macOS:** Apple silicon (arm64) only. **Linux:** the package is built on Ubuntu 22.04 (glibc 2.35 or newer).
* The new themes, fonts and modal dialogs were checked mainly on macOS (Apple silicon); on Windows and Linux the look has not been checked by eye with the same care.
