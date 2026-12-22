# SPEC: RustScan-IP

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
| Ping | `ping` | `Alive { rtt_ms }` o `Dead` | ICMP non privilegiato, fallback TCP connect |
| Hostname | `hostname` | `Hostname(Option<String>)` | reverse DNS con timeout |
| Porte | `ports` | `OpenPorts(Vec<u16>)` | TCP connect, elenco configurabile |
| MAC | `mac` | `Text("aa:bb:cc:dd:ee:ff")` o `NotAvailable` | solo macOS, solo hosts della stessa sottorete, da `/usr/sbin/arp -n` |
| Vendor | `vendor` | `Text(nome)` o `NotAvailable` | database OUI IEEE (MA-L) incorporato; MAC casuali: `(MAC privato/casuale)` |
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
rustscan-ip [TARGET] [-f FILE] [-p PORTE] [-t MS] [--threads N]
            [-o FILE] [--format csv|json|txt] [--show-dead] [-q]
```

- Porte: elenco e intervalli, es. `22,80,443` o `1-1024` (default `22,80,443`).
- Timeout default 1000 ms; thread default 200.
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
  - macOS: `~/Library/Application Support/RustScan-IP/config.toml`
  - altri sistemi: `$XDG_CONFIG_HOME/rustscan-ip/config.toml` oppure
    `~/.config/rustscan-ip/config.toml`
- Contenuto: timeout, thread, porte, ultimi IP iniziale/finale, filtro "solo
  host vivi", colonne visibili.
- Scrittura atomica (file temporaneo e rinomina). Un file mancante o corrotto
  non blocca l'avvio: si usano i valori predefiniti e viene mostrato un messaggio.
- Le modifiche valgono dalla scansione successiva.

## 8. Fuori perimetro (per ora)

- Scansioni stealth/SYN, OS fingerprinting.
- Banner HTTPS (richiede una libreria TLS).
- mDNS/NetBIOS e comandi personalizzati sugli host.
- Salvataggio delle larghezze delle colonne.
- Windows e Linux come piattaforme ufficiali: il codice e pensato per essere
  portabile, ma si testa su macOS (il MAC e disponibile solo li).

## 9. Uso etico

Scansionare solo reti proprie o per cui si ha autorizzazione.
