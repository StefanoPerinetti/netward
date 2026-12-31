# SPEC: Netward

Scanner di rete in Rust, in stile Angry IP Scanner. Workspace con tre crate:
`core` (libreria), `cli` (riga di comando) e `gui` (egui).

## 1. Input

- IP singolo: `10.0.0.5`
- Range completo: `192.168.1.1-192.168.1.254`
- Range abbreviato: `192.168.1.1-254`
- CIDR: `10.0.0.0/24` (esclusi indirizzo di rete e broadcast per prefissi
  minori di /31; per /31 e /32 tutti gli indirizzi sono host)
- Elenchi: piu target separati da virgola, spazi o newline
- File di testo con un target per riga (solo CLI, opzione `-f`)
- Solo IPv4. Righe vuote e commenti (`#`) ignorati.
- Limite di sicurezza: massimo 1.048.576 indirizzi per scansione.
- Nella GUI i campi "IP iniziale" e "IP finale" vengono uniti in `a-b`; se il
  secondo e vuoto, il primo campo accetta qualsiasi formato (CIDR, elenco).

## 2. Informazioni raccolte per ogni host (fetcher)

Ogni fetcher e indipendente e restituisce un `FetchValue`. Il nome del fetcher
e la chiave in `HostResult.values`.

| Fetcher | Chiave | Contenuto | Note |
|---|---|---|---|
| Ping | `ping` | `Alive { rtt_ms }` o `Dead` | ICMP non privilegiato e connessioni TCP alle porte di rilevamento in parallelo (connessione accettata o rifiutata = vivo); tentativi aggiuntivi; tabella ARP (voce completa = vivo); vedi sezione 3 |
| Hostname | `hostname` | `Hostname(Option<String>)` | reverse DNS con timeout |
| Porte | `ports` | `OpenPorts(Vec<u16>)` | TCP connect, elenco configurabile |
| MAC | `mac` | `Text("aa:bb:cc:dd:ee:ff")` o `NotAvailable` | tabella ARP condivisa (macOS `/usr/sbin/arp -an`, Linux `/proc/net/arp`, Windows `ARP.EXE -a`, oppure file `arp_file`); su macOS, in mancanza, `arp -n <ip>`; solo hosts della stessa sottorete |
| Vendor | `vendor` | `Text(nome)` o `NotAvailable` | database OUI IEEE (MA-L) incorporato; MAC casuali: valore neutro `(private/random MAC)` (GUI e CLI lo mostrano tradotto; l'export no) |
| Banner | `banner` | `Text("22: SSH-2.0-... \| 80: nginx/1.24 (HTTP 200)")` o `NotAvailable` | HTTP (HEAD) e servizi che parlano per primi; niente HTTPS |

Ordine di esecuzione (`default_fetchers()`): ping, hostname, ports, mac,
vendor, banner. Il ping e sempre il primo.

Regole comuni:

- Un fetcher non va mai in panic: errore = `Error(testo breve)`, dato assente =
  `NotAvailable`.
- Rispetta sempre il timeout (`timeout_ms`) e la cancellazione.
- I dati ricevuti dalla rete (banner, header HTTP) sono non fidati: lunghezza
  limitata, nessun carattere di controllo, mai usati per costruire comandi.

## 3. Comportamento dello scanner

- Concorrenza massima configurabile (default 200 host in parallelo).
- Se l'host e morto e `skip_dead_hosts = true`, gli altri fetcher non vengono
  eseguiti.
- Rilevamento degli host vivi (`PingFetcher`), nell'ordine: a) ICMP e, se
  `tcp_probe`, connessioni TCP a `probe_ports` in parallelo (accettata o
  rifiutata = vivo); b) se il tentativo non ha risposta e `arp_detect`, si
  consulta la tabella ARP (istantanea condivisa, rinnovata al massimo ogni
  250 ms, dopo almeno 300 ms dall'inizio del tentativo): voce completa =
  `Alive` con `rtt_ms` pari al tempo trascorso dal tentativo; c) altrimenti si
  ritenta fino a `retries` volte, con timeout `max(retry_timeout_ms,
  timeout_ms)`. `Alive` ed `Error` non si ritentano. Tabella vuota o illeggibile
  = nessun riconoscimento via ARP, senza errori. Voci scartate: `(incomplete)`,
  MAC broadcast, multicast, tutto zero.
- `arp_file` (`--arp-file`): la tabella si legge da file (formato BSD `arp -an` o
  `/proc/net/arp`, riconosciuto dalla prima riga) una volta per percorso; serve
  su macOS 27, dove la tabella di sistema e illeggibile per chi non ha una
  identita riconosciuta (verificato su macOS 27.3; su macOS 26 si legge).
  `--arp-file -` la legge da stdin (`arp -an | netward ... --arp-file -`): il testo
  (campo `arp_text` di `ScanConfig`, non serializzato) si legge una volta prima della
  scansione, massimo 1 MiB; stdin terminale, vuoto o troppo grande = errore e uscita 1.
  Per un file che si chiama davvero `-` si scrive `./-`.
- Gli eventi arrivano su un canale tokio mpsc: `HostStarted`, `HostDone`,
  `Progress { done, total }`, `Finished`. `Finished` viene emesso una sola volta.
- Cancellazione tramite `CancellationToken`: la scansione termina entro circa
  1 secondo, emettendo `Finished` e mantenendo i risultati parziali.
- Nessun panic su input errati: sempre `CoreError`.

## 4. Export

| Formato | Contenuto |
|---|---|
| CSV | intestazione `ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner`; una riga per host; porte separate da `;`; campi mancanti vuoti |
| JSON | array di `HostResult` con tutti i valori dei fetcher |
| TXT | una riga per host: IP, stato, RTT, hostname, porte, MAC, vendor |

L'export include tutti gli host (vivi e morti), ordinati per IP in modo numerico.

## 5. Interfaccia a riga di comando

```
netward [TARGET] [-f FILE] [-p PORTE] [-t MS] [--threads N]
            [-o FILE] [--format csv|json|txt] [--show-dead] [-q]
            [--no-tcp-probe] [--probe-ports PORTE] [--retries N]
            [--retry-timeout MS] [--no-arp] [--arp-file FILE|-]
```

- Porte: elenco e intervalli, es. `22,80,443` o `1-1024` (default `22,80,443`).
- Timeout default 1000 ms; thread default 200.
- Rilevamento: porte di rilevamento default `80,443,22,445,139,135,3389,53,8080,5900,62078`;
  tentativi aggiuntivi default 2 con timeout 3000 ms (0 non ammesso per
  `--retry-timeout`); `--no-tcp-probe`, `--no-arp` disattivano i rispettivi
  segnali; `--arp-file` deve esistere ed essere leggibile (errore e uscita 1
  prima della scansione).
- Formato di output dedotto dall'estensione, o da `--format`.
- Tabella su stdout; barra di avanzamento, riepilogo ed errori su stderr.
- Codici di uscita: 0 ok, 1 errore, 2 argomenti non validi, 130 interrotto con Ctrl-C.

## 6. Interfaccia grafica

- Campi IP iniziale/finale, pulsanti Avvia/Ferma, barra di avanzamento.
- Tabella in streaming con righe virtualizzate (testata su una /16).
- Colonne: Ip, Stato, RTT, Hostname, Porte, MAC, Vendor, Banner (quest'ultima
  nascosta di default). Ordinamento al clic sull'intestazione (IP numerico).
- Filtro "Solo host vivi", ricerca testuale su IP e hostname, menu "Colonne"
  (almeno una colonna sempre visibile), colonne ridimensionabili.
- Menu File > Esporta... (CSV, JSON, TXT) e Strumenti > Preferenze....
- Logica in `state.rs` (senza egui, testata con `cargo test`); `app.rs` si
  limita a disegnare.

## 7. Preferenze

- Salvate in un file TOML:
  - macOS: `~/Library/Application Support/Netward/config.toml`
  - altri sistemi: `$XDG_CONFIG_HOME/netward/config.toml` oppure
    `~/.config/netward/config.toml`
- Contenuto: timeout, thread, porte, rilevamento TCP e relative porte, tentativi
  aggiuntivi e loro timeout, uso della tabella ARP, ultimi IP iniziale/finale,
  filtro "solo host vivi", colonne visibili. I file senza i campi nuovi si
  leggono con i valori predefiniti. Nessun controllo per `arp_file` nella GUI.
- Scrittura atomica (file temporaneo e rinomina). Un file mancante o corrotto
  non blocca l'avvio: si usano i valori predefiniti e viene mostrato un messaggio.
- Le modifiche valgono dalla scansione successiva.

## 8. Fuori perimetro (per ora)

- Scansioni stealth/SYN, OS fingerprinting.
- Banner HTTPS (richiede una libreria TLS).
- mDNS/NetBIOS e comandi personalizzati sugli host.
- Salvataggio delle larghezze delle colonne.
- Windows e Linux come piattaforme ufficiali: il codice e pensato per essere
  portabile, ma si testa su macOS (macOS 26 e 27). La lettura della tabella ARP
  su Linux e Windows e implementata ma non provata su macchine reali.

## 9. Uso etico

Scansionare solo reti proprie o per cui si ha autorizzazione.
