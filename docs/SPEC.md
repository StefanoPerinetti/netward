# SPEC: RustScan-IP

## Input
- Range: 192.168.1.1-192.168.1.254 oppure 192.168.1.1-254
- CIDR: 10.0.0.0/24
- Singolo IP: 10.0.0.5
- Lista: piu target separati da virgola, newline o spazi; file di testo con un target per riga
- Solo IPv4 nell'MVP. Righe vuote e commenti (#) ignorati.
- Limite di sicurezza: massimo 1.048.576 indirizzi per scansione.

## Per ogni host
| Campo | Fetcher | Note |
|---|---|---|
| vivo/morto + RTT | ping | ICMP non privilegiato, fallback TCP connect |
| hostname | hostname | reverse DNS con timeout |
| porte aperte | ports | TCP connect, lista configurabile |

## Comportamento dello scanner
- Concorrenza massima configurabile (default 200).
- Il fetcher "ping" e sempre il primo. Se l'host e morto e skip_dead_hosts = true,
  gli altri fetcher non vengono eseguiti.
- Gli eventi arrivano su un canale tokio mpsc: HostStarted, HostDone, Progress, Finished.
- Cancellazione tramite CancellationToken: lo scanner emette Finished e termina entro 1 secondo.
- Nessun panic su input errati: sempre CoreError.

## Export
CSV (intestazione + una riga per host), JSON (array di oggetti), TXT (una riga per host).
Le porte aperte sono separate da punto e virgola nel CSV.

## Uso etico
Scansionare solo reti proprie o per cui si ha autorizzazione.