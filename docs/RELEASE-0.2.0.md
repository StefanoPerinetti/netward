# Release Notes — Netward v0.2.0

**Data di rilascio / Release Date:** (da completare alla pubblicazione / fill in when publishing)

---

## Italiano

### Novità

* **Pacchetti per Windows e Linux**, oltre a quello per macOS. Ogni archivio ha il suo file `.sha256`. Su Linux, `install-desktop.sh` aggiunge Netward al menu e al dock.
* **Rilevamento degli host molto più completo:** oltre al ping ICMP, Netward prova connessioni TCP alle porte più comuni e legge la tabella ARP del sistema, così trova anche telefoni, TV e PC Windows che non rispondono al ping. Gli host che non rispondono vengono ritentati con un timeout più lungo.
* **MAC e produttore** (Vendor) su macOS, Windows e Linux, ricavati dalla tabella ARP.
* **Nuove opzioni della riga di comando:** `--no-tcp-probe`, `--probe-ports`, `--retries`, `--retry-timeout`, `--no-arp`, `--arp-file`. Le stesse impostazioni sono nelle Preferenze della GUI ("Rilevamento degli host").
* **Interfaccia grafica:** pulsante **Sfoglia...** con la finestra di sistema per scegliere dove salvare; l'estensione del file di esportazione segue il formato scelto; copia e incolla funzionanti; icona dell'applicazione nella finestra, nella barra e nel file `.exe`; aggiornata a egui/eframe 0.38.

### Correzioni

* Windows: la GUI non apre più una finestra di console, né lampeggiano finestre durante la scansione.
* Windows: la concorrenza non viene più ridotta a 27 per un limite di file che su Windows non esiste.
* Test di rete e di Ctrl-C resi stabili in CI.

### Limiti noti

* **macOS 27:** Apple limita la lettura della tabella ARP ai programmi con un'identità riconosciuta, quindi MAC, Vendor e riconoscimento via ARP non funzionano dal programma. Soluzione: `arp -an > /tmp/arp.txt` da Terminale, poi `netward ... --arp-file /tmp/arp.txt`. Su macOS 26, Windows e Linux funziona senza interventi.
* **Firma:** i programmi non sono firmati. Su Windows SmartScreen chiede conferma; su macOS l'app è firmata solo *ad-hoc* (tasto destro > Apri, oppure `xattr -cr Netward.app`).
* **macOS:** solo Apple silicon (arm64). Per un Mac Intel compila dai sorgenti.
* **Linux:** il pacchetto è compilato su Ubuntu 22.04 (glibc 2.35 o più recente).
* **Localizzazione:** interfaccia e messaggi solo in italiano (vedi `T6.8`).
* Provato su macOS (Apple silicon), Windows 11 e Ubuntu 26.04 LTS; altri sistemi non sono stati verificati.

---

## English

### What's new

* **Packages for Windows and Linux**, in addition to macOS. Every archive comes with its `.sha256` file. On Linux, `install-desktop.sh` adds Netward to the applications menu and the dock.
* **Much more complete host detection:** besides ICMP ping, Netward tries TCP connections to the most common ports and reads the system ARP table, so it also finds phones, TVs and Windows PCs that do not answer ping. Hosts that do not answer are retried with a longer timeout.
* **MAC address and Vendor** on macOS, Windows and Linux, taken from the ARP table.
* **New command-line options:** `--no-tcp-probe`, `--probe-ports`, `--retries`, `--retry-timeout`, `--no-arp`, `--arp-file`. The same settings are in the GUI Preferences ("Rilevamento degli host").
* **Graphical interface:** a **Sfoglia...** (Browse) button with the system save dialog; the export file extension follows the chosen format; working copy and paste; application icon in the window, taskbar and `.exe` file; updated to egui/eframe 0.38.

### Fixes

* Windows: the GUI no longer opens a console window, and no windows flash during a scan.
* Windows: concurrency is no longer reduced to 27 because of an open-files limit that does not exist on Windows.
* Network and Ctrl-C tests made stable in CI.

### Known limitations

* **macOS 27:** Apple restricts reading the ARP table to programs with a recognised identity, so MAC, Vendor and ARP-based detection do not work from the program. Workaround: `arp -an > /tmp/arp.txt` in Terminal, then `netward ... --arp-file /tmp/arp.txt`. On macOS 26, Windows and Linux it works with no extra steps.
* **Signing:** the programs are not signed. On Windows SmartScreen asks for confirmation; on macOS the app is only *ad-hoc* signed (right-click > Open, or `xattr -cr Netward.app`).
* **macOS:** Apple silicon (arm64) only. On an Intel Mac, build from source.
* **Linux:** the package is built on Ubuntu 22.04 (glibc 2.35 or newer).
* **Localization:** the interface and messages are in Italian only (see `T6.8`).
* Tested on macOS (Apple silicon), Windows 11 and Ubuntu 26.04 LTS; other systems have not been verified.
