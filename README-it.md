<img src="assets/icon.png" width="128">
# Netward

[English](README.md) | **Italiano**

Scanner di rete per IPv4 in Rust, nello stile di Angry IP Scanner: scansiona intervalli di indirizzi, mostra quali host rispondono e raccoglie hostname, porte TCP aperte e banner dei servizi. Ha un'interfaccia a riga di comando (`netward`) e una grafica (`netward-gui`), entrambe basate sulla stessa libreria.

> **Usa Netward solo su reti tue o per le quali hai un'autorizzazione esplicita.** La scansione genera traffico che può essere registrato o segnalato dai dispositivi e dagli amministratori di rete. Vedi [Cosa invia Netward](#cosa-invia-netward).

## Funzioni

- Input: IP singolo, intervallo (`192.168.1.1-254`), CIDR (`10.0.0.0/24`), elenchi separati da virgola o spazi, file con un target per riga.
- Per ogni host: stato (vivo, morto, errore), tempo di risposta, hostname (DNS inverso), porte TCP aperte e banner dei servizi.
- Scansione concorrente, con timeout e numero di host in parallelo configurabili.
- Esportazione in CSV, JSON e TXT.
- Interfaccia grafica con tabella in streaming, ordinamento, filtro per host vivi, ricerca, colonne selezionabili e ridimensionabili, preferenze salvate su file.
- Pensato per dare risultati affidabili: se il sistema esaurisce i file aperti, Netward riduce la concorrenza e segnala gli host non verificati invece di dichiararli morti.

## Scarica

I pacchetti pronti sono nella [pagina delle release](https://github.com/StefanoPerinetti/netward/releases). Ogni archivio contiene `netward` (riga di comando), `netward-gui` (interfaccia grafica), le licenze e questi README. Accanto a ogni archivio c'è un file `.sha256` per controllare il download.

| Sistema | File |
|---|---|
| macOS (Apple silicon) | `Netward-<versione>-macos-arm64.zip` |
| Windows (64 bit) | `Netward-<versione>-windows-x86_64.zip` |
| Linux (64 bit) | `Netward-<versione>-linux-x86_64.tar.gz` |

Per un Mac Intel compila dai sorgenti (vedi [Compilare](#compilare)).

**macOS.** Decomprimi e trascina `Netward.app` in Applicazioni. L'app è firmata solo in modo *ad-hoc*, quindi su un altro Mac il primo avvio viene bloccato: **tasto destro > Apri**, oppure da Terminale `xattr -cr Netward.app`.

**Windows.** Decomprimi e avvia `netward-gui.exe`. I programmi non sono firmati, quindi SmartScreen può mostrare "Windows ha protetto il PC": premi **Ulteriori informazioni** e poi **Esegui comunque**. Il programma a riga di comando si usa da PowerShell: `.\netward.exe 192.168.1.0/24`.

**Linux.** Estrai con `tar xzf Netward-*-linux-x86_64.tar.gz`, poi avvia `./netward-gui` oppure `./netward`. Per aggiungere Netward al menu delle applicazioni e al dock esegui `./install-desktop.sh` dalla cartella estratta (scrive solo nella tua cartella personale; `./install-desktop.sh --uninstall` lo rimuove). Il pacchetto è compilato su Ubuntu 22.04, quindi serve un sistema recente almeno quanto quello (glibc 2.35). L'interfaccia grafica usa le librerie di un normale desktop (X11 o Wayland, OpenGL, xkbcommon), di solito già installate; su un sistema Debian o Ubuntu minimale:

```bash
sudo apt install libxkbcommon0 libwayland-client0 libx11-6 libxcursor1 libxrandr2 libxi6 libgl1
```

La finestra per salvare dell'interfaccia grafica usa il portale del desktop (`xdg-desktop-portal`), presente nelle distribuzioni desktop più comuni.

Per controllare un download: `sha256sum -c <file>.sha256` (Linux), `shasum -a 256 -c <file>.sha256` (macOS), oppure `Get-FileHash <file> -Algorithm SHA256` in PowerShell (Windows) e confronta con il file `.sha256`.

## Compilare

Serve una versione recente di Rust (`rustc --version`; installa con [rustup](https://rustup.rs)).

```bash
git clone https://github.com/StefanoPerinetti/netward.git netward
cd netward
cargo build --release
```

I programmi si trovano in `target/release/`: `netward` (riga di comando) e `netward-gui` (interfaccia grafica).

Netward è sviluppato su macOS e provato su macOS (Apple silicon), Windows 11 e Ubuntu 26.04 LTS. Altri sistemi e distribuzioni dovrebbero funzionare ma non sono stati verificati.

## Uso da riga di comando

```bash
netward 192.168.1.0/24
netward 192.168.1.1-100 -p 22,80,443,8000-8010 -t 2000
netward -f elenco.txt -o risultati.csv
netward 10.0.0.0/24 --show-dead --format json -o risultati.json
```

| Opzione | Significato | Predefinito |
|---|---|---|
| `TARGET` | IP, intervallo, CIDR o elenco | – |
| `-f`, `--file FILE` | file con un target per riga (`#` per i commenti) | – |
| `-p`, `--ports PORTE` | porte e intervalli, es. `22,80,8000-8010` | `22,80,443` |
| `-t`, `--timeout MS` | timeout per operazione, in millisecondi | `1000` |
| `--threads N` | host elaborati in parallelo | `200` |
| `--no-tcp-probe` | non usare le connessioni TCP per riconoscere gli host (solo ping ICMP) | no |
| `--probe-ports PORTE` | porte usate per riconoscere gli host vivi | `80,443,22,445,139,135,3389,53,8080,5900,62078` |
| `--retries N` | tentativi aggiuntivi per gli host che non rispondono | `2` |
| `--retry-timeout MS` | timeout dei tentativi aggiuntivi | `3000` |
| `--no-arp` | non usare la tabella ARP per riconoscere gli host | no |
| `--arp-file FILE` | usa questa tabella ARP (output di `arp -an` o `/proc/net/arp`) al posto di quella del sistema; `-` la legge dallo standard input | – |
| `-o`, `--output FILE` | salva i risultati; il formato si deduce dall'estensione | – |
| `--format csv\|json\|txt` | formato dell'esportazione | dall'estensione |
| `--show-dead` | mostra anche gli host morti e quelli in errore | no |
| `-q`, `--quiet` | nessuna barra di avanzamento né avvisi | no |
| `--lang CODICE` | lingua di messaggi e aiuto (`en`, `it`); la variabile `NETWARD_LANG` fa lo stesso | lingua del sistema |

La tabella esce su stdout; barra di avanzamento, riepilogo ed errori su stderr. Codici di uscita: `0` tutto bene, `1` errore, `2` argomenti non validi, `130` interrotto con Ctrl-C (i risultati parziali vengono comunque stampati e salvati).

Con CIDR minori di /31 gli indirizzi di rete e di broadcast sono esclusi. Il limite è di 1.048.576 indirizzi per scansione.

## Interfaccia grafica

Avvia `netward-gui`, scrivi l'indirizzo iniziale e finale (oppure un CIDR nel primo campo, lasciando vuoto il secondo) e premi **Avvia**. La tabella si riempie mentre la scansione procede. L'interfaccia segue la lingua del sistema (vedi [Lingue](#lingue)).

- Un clic sull'intestazione ordina (gli IP si ordinano in modo numerico).
- **Solo host vivi** e il campo **Cerca** filtrano le righe; il menu **Colonne** mostra o nasconde le colonne (Banner è nascosta all'inizio).
- **File > Esporta...** salva in CSV, JSON o TXT (il pulsante **Sfoglia...** apre la finestra di sistema per salvare); **Strumenti > Preferenze...** imposta la lingua, il timeout, i thread, le porte e le opzioni di rilevamento degli host per le scansioni successive.
- Le preferenze, gli ultimi indirizzi e le colonne visibili sono salvati in:
  - macOS: `~/Library/Application Support/Netward/config.toml`
  - altri sistemi: `$XDG_CONFIG_HOME/netward/config.toml` oppure `~/.config/netward/config.toml`

Un file di configurazione mancante o danneggiato non impedisce l'avvio: si usano i valori predefiniti e viene mostrato un messaggio.

## Formati di esportazione

- **CSV**: `ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner`. `alive` vale `true`, `false` oppure `error` (host non verificato per esaurimento di risorse). Le porte sono separate da `;`.
- **JSON**: un array di oggetti, con tutti i valori raccolti per ogni host.
- **TXT**: una riga per host, pensata per la lettura; i campi mancanti sono omessi, quindi per elaborazioni automatiche usa CSV o JSON.

## Come rileva gli host

Netward considera vivo un host se almeno uno di questi segnali arriva:

1. **Ping ICMP** (senza privilegi di amministratore).
2. **Connessione TCP** a una delle porte di rilevamento (`--probe-ports`), in parallelo al ping: sia una porta aperta sia una connessione rifiutata dimostrano che l'host c'è.
3. **Tabella ARP**: un host che scarta ICMP e TCP (molti PC Windows, TV, telefoni in standby) risponde comunque all'ARP; se il sistema ha una voce completa per quell'indirizzo, l'host è presente.

Un host che non risponde viene riprovato (`--retries`, di norma 2 volte) con un timeout più largo (`--retry-timeout`), perché telefoni e tablet in standby rispondono spesso solo al secondo o terzo tentativo. Per gli host vivi raccoglie poi hostname, MAC, produttore, porte e banner.

L'RTT mostrato per gli host riconosciuti solo dalla tabella ARP (di solito circa 1000 ms) è il tempo dopo cui li abbiamo riconosciuti, non una vera latenza di rete.

Il rilevamento è pensato per chi cerca gli indirizzi liberi: preferisce segnalare un host in più, piuttosto che dichiarare libero un indirizzo occupato.

## Limiti noti

- **Host che non rispondono a nulla.** Un dispositivo spento o in sospensione profonda, che non risponde né a ICMP, né a TCP, né all'ARP, risulta libero. Su Wi-Fi alcuni telefoni rispondono solo a tratti: se ne manca qualcuno, prova `--retries 4` oppure `-t 2000`. Il numero di host trovati può variare di poco da una scansione all'altra.
- **La tabella ARP può essere vecchia.** Un host appena spento può restare nella tabella del sistema per qualche minuto e risultare ancora vivo. Funziona solo per gli host della stessa rete locale.
- **Solo IPv4.**
- **Tabella ARP su macOS 27.** Apple ha limitato la lettura della tabella ARP: un programma senza un'identità riconosciuta (come Netward costruito dai sorgenti) la vede vuota, quindi il riconoscimento tramite ARP e le colonne MAC e Vendor non funzionano. Lo stesso vale per i programmi che lancia. Soluzione: da Terminale passa la tabella al programma: `arp -an | netward 192.168.1.0/24 --arp-file -`. (Oppure salvala con `arp -an > /tmp/arp.txt` e usa `--arp-file /tmp/arp.txt`.) Perché la tabella contenga gli host, fai prima una scansione, così il sistema li ha imparati. Verificato: su macOS 26, Windows e Linux la tabella si legge senza problemi.
- **MAC privati.** iPhone, iPad e molti Mac usano un indirizzo casuale per ogni rete: la colonna Vendor mostra `(MAC privato/casuale)` (tradotto nella lingua dell'interfaccia), perché il produttore non si può ricavare. I file esportati contengono sempre il testo inglese `(private/random MAC)`.
- **Banner:** solo HTTP in chiaro e servizi che parlano per primi (SSH, FTP, SMTP...). Le porte HTTPS non sono sondate.
- **Il tempo di una scansione è dominato dai timeout degli host che non rispondono.** Con i valori predefiniti un indirizzo libero costa circa 7 secondi (1 + 3 + 3, per i tentativi aggiuntivi): una `/24` si scandisce in circa 15 secondi; una `/16` con 200 host in parallelo richiede circa 40 minuti, ridotti a circa 5 minuti e mezzo con `--retries 0`.
- **Limite di file aperti.** Netward alza il limite del processo fino a 10240 e riduce da solo la concorrenza se non basta, avvisandoti. Su una rete grande con un limite basso la scansione sarà più lenta, ma i risultati restano corretti.

## Cosa invia Netward

- Un ping ICMP a ogni indirizzo e, in parallelo, connessioni TCP alle porte di rilevamento (rifiutate o accettate, senza inviare dati); per gli host che non rispondono, fino a 2 tentativi aggiuntivi.
- La lettura della tabella ARP del sistema (macOS: `/usr/sbin/arp -an`; Linux: `/proc/net/arp`; Windows: `ARP.EXE -a`).
- Una richiesta DNS inversa per ogni host vivo.
- Un tentativo di connessione TCP a ciascuna delle porte scelte.
- Sulle porte già risultate aperte: per le porte HTTP (80, 8000, 8008, 8080, 8888) una richiesta `HEAD /` con `User-Agent: netward`, **visibile nei registri dei server**; sulle altre porte solo ascolto, senza inviare dati.

Netward non invia dati altrove e non contiene telemetria. L'unica connessione che esce dalla scansione è quella verso gli indirizzi che scegli.

## Lingue

Netward parla **italiano** e **inglese**, sia nell'interfaccia grafica sia nel programma a riga di comando. La lingua si sceglie da sola in base alle impostazioni del sistema; la puoi forzare con `--lang it` (o con la variabile `NETWARD_LANG`) da riga di comando, e da **Strumenti > Preferenze > Lingua** nell'interfaccia grafica. I file esportati (CSV, JSON, TXT) sono uguali in ogni lingua.

Altre lingue sono benvenute e non serve conoscere Rust: una traduzione è un file di testo. Vedi [docs/TRANSLATING-it.md](docs/TRANSLATING-it.md). Limiti noti: i messaggi di errore dell'analisi degli argomenti (per esempio un'opzione sconosciuta) sono sempre in inglese, e l'interfaccia grafica per ora può mostrare solo lingue scritte con alfabeto latino, cirillico o greco.

## Struttura del progetto

Un workspace Cargo con tre crate:

- `crates/core`: libreria con la logica (parsing dei target, fetcher, scanner concorrente, esportazione);
- `crates/cli`: il programma `netward`;
- `crates/gui`: il programma `netward-gui`, basato su [egui](https://github.com/emilk/egui).

Per sviluppare: `make check` esegue formattazione, `clippy` con avvisi come errori e tutti i test. Le specifiche sono in `docs/SPEC.md` e lo stato dei lavori in `docs/TASKS.md`.

Il progetto è stato scritto con l'assistenza di un modello di intelligenza artificiale in locale, seguendo le regole di `AGENTS.md`, con revisione e verifica manuale da parte dell'autore.

## Idee per le prossime versioni

NetBIOS e mDNS per nomi e dispositivi in standby, comandi personalizzati su un host (ssh, ping, apri nel browser), larghezze delle colonne salvate, banner HTTPS, altre lingue dell'interfaccia.

## Licenza

Netward è software libero, distribuito con licenza **GNU General Public License, versione 3 o successiva** (`GPL-3.0-or-later`). Puoi usarlo, studiarlo, modificarlo e ridistribuirlo; le versioni modificate che distribuisci devono mantenere la stessa licenza e fornire il codice sorgente. Il testo completo è nel file [LICENSE](LICENSE).

Il database dei produttori delle schede di rete è ricavato dal registro pubblico OUI dell'IEEE.
