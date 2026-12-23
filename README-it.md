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

## Compilare

Serve una versione recente di Rust (`rustc --version`; installa con [rustup](https://rustup.rs)).

```bash
git clone https://github.com/StefanoPerinetti/netward.git netward
cd netward
cargo build --release
```

I programmi si trovano in `target/release/`: `netward` (riga di comando) e `netward-gui` (interfaccia grafica).

Netward è sviluppato e provato su **macOS**. Il codice è pensato per essere portabile, ma Linux e Windows non sono stati verificati.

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
| `-o`, `--output FILE` | salva i risultati; il formato si deduce dall'estensione | – |
| `--format csv\|json\|txt` | formato dell'esportazione | dall'estensione |
| `--show-dead` | mostra anche gli host morti e quelli in errore | no |
| `-q`, `--quiet` | nessuna barra di avanzamento né avvisi | no |

La tabella esce su stdout; barra di avanzamento, riepilogo ed errori su stderr. Codici di uscita: `0` tutto bene, `1` errore, `2` argomenti non validi, `130` interrotto con Ctrl-C (i risultati parziali vengono comunque stampati e salvati).

Con CIDR minori di /31 gli indirizzi di rete e di broadcast sono esclusi. Il limite è di 1.048.576 indirizzi per scansione.

## Interfaccia grafica

Avvia `netward-gui`, scrivi l'indirizzo iniziale e finale (oppure un CIDR nel primo campo, lasciando vuoto il secondo) e premi **Avvia**. La tabella si riempie mentre la scansione procede.

- Un clic sull'intestazione ordina (gli IP si ordinano in modo numerico).
- **Solo host vivi** e il campo **Cerca** filtrano le righe; il menu **Colonne** mostra o nasconde le colonne (Banner è nascosta all'inizio).
- **File > Esporta...** salva in CSV, JSON o TXT; **Strumenti > Preferenze...** imposta timeout, thread e porte per le scansioni successive.
- Le preferenze, gli ultimi indirizzi e le colonne visibili sono salvati in:
  - macOS: `~/Library/Application Support/Netward/config.toml`
  - altri sistemi: `$XDG_CONFIG_HOME/netward/config.toml` oppure `~/.config/netward/config.toml`

Un file di configurazione mancante o danneggiato non impedisce l'avvio: si usano i valori predefiniti e viene mostrato un messaggio.

## Formati di esportazione

- **CSV**: `ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner`. `alive` vale `true`, `false` oppure `error` (host non verificato per esaurimento di risorse). Le porte sono separate da `;`.
- **JSON**: un array di oggetti, con tutti i valori raccolti per ogni host.
- **TXT**: una riga per host, pensata per la lettura; i campi mancanti sono omessi, quindi per elaborazioni automatiche usa CSV o JSON.

## Come rileva gli host

Netward considera vivo un host che risponde a un ping ICMP (senza privilegi di amministratore; se il socket non è disponibile prova una connessione TCP). Per gli host vivi raccoglie poi hostname, porte e banner.

## Limiti noti

- **Il rilevamento si basa sul ping.** Un host che non risponde al ping, per esempio per un firewall, risulta morto anche se ha porte aperte. Su Wi-Fi molti telefoni rispondono in ritardo o per niente: prova `-t 2000`. Il numero di host trovati può variare da una scansione all'altra.
- **Solo IPv4.**
- **MAC e produttore su macOS 27.** Apple limita ai soli programmi con uno speciale permesso la lettura dei MAC degli altri host della rete; Netward non lo possiede, quindi le colonne MAC e Vendor restano vuote su quella versione (la CLI le nasconde se sono vuote). Su altri sistemi la lettura del MAC non è stata verificata.
- **Banner:** solo HTTP in chiaro e servizi che parlano per primi (SSH, FTP, SMTP...). Le porte HTTPS non sono sondate.
- **Il tempo di una scansione è dominato dai timeout degli host che non rispondono.** Per una `/16` con timeout di 1 secondo e 200 host in parallelo servono circa 5 minuti e mezzo.
- **Limite di file aperti.** Netward alza il limite del processo fino a 10240 e riduce da solo la concorrenza se non basta, avvisandoti. Su una rete grande con un limite basso la scansione sarà più lenta, ma i risultati restano corretti.

## Cosa invia Netward

- Un ping ICMP a ogni indirizzo (o, in mancanza del socket ICMP, tentativi di connessione TCP).
- Una richiesta DNS inversa per ogni host vivo.
- Un tentativo di connessione TCP a ciascuna delle porte scelte.
- Sulle porte già risultate aperte: per le porte HTTP (80, 8000, 8008, 8080, 8888) una richiesta `HEAD /` con `User-Agent: netward`, **visibile nei registri dei server**; sulle altre porte solo ascolto, senza inviare dati.

Netward non invia dati altrove e non contiene telemetria. L'unica connessione che esce dalla scansione è quella verso gli indirizzi che scegli.

## Struttura del progetto

Un workspace Cargo con tre crate:

- `crates/core`: libreria con la logica (parsing dei target, fetcher, scanner concorrente, esportazione);
- `crates/cli`: il programma `netward`;
- `crates/gui`: il programma `netward-gui`, basato su [egui](https://github.com/emilk/egui).

Per sviluppare: `make check` esegue formattazione, `clippy` con avvisi come errori e tutti i test. Le specifiche sono in `docs/SPEC.md` e lo stato dei lavori in `docs/TASKS.md`.

Il progetto è stato scritto con l'assistenza di un modello di intelligenza artificiale in locale, seguendo le regole di `AGENTS.md`, con revisione e verifica manuale da parte dell'autore.

## Idee per le prossime versioni

NetBIOS e mDNS per nomi e MAC, comandi personalizzati su un host (ssh, ping, apri nel browser), larghezze delle colonne salvate, rilevamento anche con TCP per gli host che filtrano il ping, banner HTTPS.

## Licenza

Netward è software libero, distribuito con licenza **GNU General Public License, versione 3 o successiva** (`GPL-3.0-or-later`). Puoi usarlo, studiarlo, modificarlo e ridistribuirlo; le versioni modificate che distribuisci devono mantenere la stessa licenza e fornire il codice sorgente. Il testo completo è nel file [LICENSE](LICENSE).

Il database dei produttori delle schede di rete è ricavato dal registro pubblico OUI dell'IEEE.
