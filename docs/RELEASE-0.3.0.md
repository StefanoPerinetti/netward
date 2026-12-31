# Release Notes — Netward v0.3.0

**Data di rilascio / Release Date:** (da completare alla pubblicazione / fill in when publishing)

---

## Italiano

### Novità

* **Interfaccia e riga di comando in italiano e in inglese.** La lingua si sceglie da sola in base al sistema (macOS, Windows e Linux). Si può cambiare da **Strumenti > Preferenze > Lingua** (ha effetto subito e viene ricordata) oppure, da riga di comando, con `--lang it|en` o con la variabile `NETWARD_LANG`.
* **Aiuto (`--help`), messaggi di errore, avvisi, riepilogo e intestazioni della tabella** nella lingua scelta; nella GUI menu, finestre, messaggi di stato e validazioni.
* **Altre lingue sono benvenute:** una traduzione è un solo file di testo e non serve conoscere Rust. La guida è in [`docs/TRANSLATING-it.md`](https://github.com/StefanoPerinetti/netward/blob/master/docs/TRANSLATING-it.md) ([English](https://github.com/StefanoPerinetti/netward/blob/master/docs/TRANSLATING.md)); controlli automatici verificano che ogni traduzione sia completa e che i segnaposto coincidano.

### Cambiamenti da conoscere

* **File esportati (CSV, JSON, TXT) uguali in ogni lingua.** Per questo alcuni valori testuali ora sono neutri, in inglese: il marcatore dei MAC casuali nella colonna Vendor passa da `(MAC privato/casuale)` a `(private/random MAC)`, e i valori di errore da `troppi file aperti` a `too many open files` e da `risorse di sistema esaurite` a `system resources exhausted`. **Se elabori i file esportati con un programma, aggiorna i confronti con questi testi.** A video il testo resta tradotto nella lingua scelta.
* Il file delle impostazioni della GUI ha un nuovo campo `language` (`auto` per seguire il sistema). I file vecchi continuano a funzionare.

### Correzioni e lavoro interno

* I messaggi all'avvio (per esempio file delle impostazioni illeggibile) escono già nella lingua scelta; cambiare lingua non azzera le larghezze delle colonne.
* Test più stabili in CI (scansione Ctrl-C su Linux).
* Da questa versione il codice nuovo è scritto in inglese, per aprire il progetto ai contributi.

### Limiti noti

* Lingue disponibili: italiano e inglese. Le altre dipendono dai contributi. L'interfaccia grafica per ora mostra solo lingue scritte con alfabeto latino, cirillico o greco.
* I messaggi di errore dell'analisi degli argomenti da riga di comando (per esempio "unexpected argument") restano in inglese.
* **macOS 27:** Apple limita la lettura della tabella ARP ai programmi con un'identità riconosciuta, quindi MAC, Vendor e riconoscimento via ARP non funzionano dal programma. Soluzione: `arp -an > /tmp/arp.txt` da Terminale, poi `netward ... --arp-file /tmp/arp.txt`. Su macOS 26, Windows e Linux funziona senza interventi.
* **Firma:** i programmi non sono firmati. Su Windows SmartScreen chiede conferma; su macOS l'app è firmata solo *ad-hoc* (tasto destro > Apri, oppure `xattr -cr Netward.app`).
* **macOS:** solo Apple silicon (arm64). **Linux:** pacchetto compilato su Ubuntu 22.04 (glibc 2.35 o più recente).
* Provato su macOS (Apple silicon), Windows 11 e Ubuntu 26.04 LTS; altri sistemi non sono stati verificati.

---

## English

### What's new

* **Interface and command line in Italian and English.** The language is chosen automatically from the system (macOS, Windows and Linux). You can change it in **Tools > Preferences > Language** (it applies immediately and is remembered) or, on the command line, with `--lang it|en` or the `NETWARD_LANG` variable.
* **Help (`--help`), error messages, warnings, the summary and the table headers** in the chosen language; in the GUI, menus, windows, status messages and validation messages.
* **More languages are welcome:** a translation is a single text file and you do not need to know Rust. The guide is in [`docs/TRANSLATING.md`](https://github.com/StefanoPerinetti/netward/blob/master/docs/TRANSLATING.md) ([Italiano](https://github.com/StefanoPerinetti/netward/blob/master/docs/TRANSLATING-it.md)); automatic checks verify that every translation is complete and that the placeholders match.

### Changes you should know about

* **Exported files (CSV, JSON, TXT) are identical in every language.** For that reason some text values are now neutral, in English: the marker for random MAC addresses in the Vendor column changes from `(MAC privato/casuale)` to `(private/random MAC)`, and the error values from `troppi file aperti` to `too many open files` and from `risorse di sistema esaurite` to `system resources exhausted`. **If you process exported files with a program, update any comparison with these texts.** On screen the text is still shown translated into the chosen language.
* The GUI settings file has a new `language` field (`auto` follows the system). Old files keep working.

### Fixes and internal work

* Startup messages (for example an unreadable settings file) are already in the chosen language; changing language no longer resets the column widths.
* More stable CI tests (Ctrl-C scan on Linux).
* From this version on, new code is written in English, to open the project to contributions.

### Known limitations

* Available languages: Italian and English; others depend on contributions. The graphical interface can currently display only languages written in the Latin, Cyrillic or Greek alphabets.
* Error messages produced by the command-line parser itself (for example "unexpected argument") remain in English.
* **macOS 27:** Apple restricts reading the ARP table to programs with a recognised identity, so MAC, Vendor and ARP-based detection do not work from the program. Workaround: `arp -an > /tmp/arp.txt` in Terminal, then `netward ... --arp-file /tmp/arp.txt`. On macOS 26, Windows and Linux it works with no extra steps.
* **Signing:** the programs are not signed. On Windows SmartScreen asks for confirmation; on macOS the app is only *ad-hoc* signed (right-click > Open, or `xattr -cr Netward.app`).
* **macOS:** Apple silicon (arm64) only. **Linux:** the package is built on Ubuntu 22.04 (glibc 2.35 or newer).
* Tested on macOS (Apple silicon), Windows 11 and Ubuntu 26.04 LTS; other systems have not been verified.
