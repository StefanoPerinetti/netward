<img src="assets/icon.png" width="128">
# Netward

**English** | [Italiano](README-it.md)

An IPv4 network scanner written in Rust, in the style of Angry IP Scanner: it scans address ranges, shows which hosts respond, and collects hostnames, open TCP ports and service banners. It comes with a command-line interface (`netward`) and a graphical one (`netward-gui`), both built on the same library.

> **Use Netward only on networks you own or have explicit permission to scan.** Scanning generates traffic that devices and network administrators may log or report. See [What Netward sends](#what-netward-sends).

## Features

- Input: a single IP, a range (`192.168.1.1-254`), a CIDR block (`10.0.0.0/24`), lists separated by commas or spaces, or a file with one target per line.
- For each host: status (alive, dead, error), response time, hostname (reverse DNS), open TCP ports and service banners.
- Concurrent scanning, with configurable timeout and number of hosts scanned in parallel.
- Export to CSV, JSON and TXT.
- Graphical interface with a streaming table, sorting, an alive-only filter, search, selectable and resizable columns, and preferences saved to a file.
- Built to give reliable results: if the system runs out of open files, Netward lowers its concurrency and flags the hosts it could not verify instead of reporting them as dead.

## Building

You need a recent version of Rust (`rustc --version`; install it with [rustup](https://rustup.rs)).

```bash
git clone https://github.com/StefanoPerinetti/netward.git netward
cd netward
cargo build --release
```

The programs end up in `target/release/`: `netward` (command line) and `netward-gui` (graphical interface).

Netward is developed and tested on **macOS**. The code is meant to be portable, but Linux and Windows have not been verified.

## Command-line usage

```bash
netward 192.168.1.0/24
netward 192.168.1.1-100 -p 22,80,443,8000-8010 -t 2000
netward -f hosts.txt -o results.csv
netward 10.0.0.0/24 --show-dead --format json -o results.json
```

| Option | Meaning | Default |
|---|---|---|
| `TARGET` | IP, range, CIDR block or list | – |
| `-f`, `--file FILE` | file with one target per line (`#` starts a comment) | – |
| `-p`, `--ports PORTS` | ports and ranges, e.g. `22,80,8000-8010` | `22,80,443` |
| `-t`, `--timeout MS` | timeout per operation, in milliseconds | `1000` |
| `--threads N` | hosts processed in parallel | `200` |
| `-o`, `--output FILE` | save the results; the format is deduced from the extension | – |
| `--format csv\|json\|txt` | export format | from the extension |
| `--show-dead` | also show dead hosts and hosts with errors | off |
| `-q`, `--quiet` | no progress bar and no warnings | off |

The table goes to stdout; the progress bar, the summary and errors go to stderr. Exit codes: `0` success, `1` error, `2` invalid arguments, `130` interrupted with Ctrl-C (partial results are still printed and saved).

For CIDR blocks smaller than /31, the network and broadcast addresses are excluded. A scan is limited to 1,048,576 addresses.

## Graphical interface

Run `netward-gui`, type the first and last address (or a CIDR block in the first field, leaving the second empty) and press **Avvia** (Start). The table fills in as the scan progresses.

> The graphical interface and the messages of the command-line program are currently in Italian; an English version is planned.

- Click a column header to sort (IP addresses sort numerically).
- **Solo host vivi** (alive hosts only) and the **Cerca** (search) field filter the rows; the **Colonne** (columns) menu shows or hides columns (Banner is hidden at first).
- **File > Esporta...** saves to CSV, JSON or TXT; **Strumenti > Preferenze...** sets timeout, threads and ports for later scans.
- Preferences, the last addresses used and the visible columns are saved to:
  - macOS: `~/Library/Application Support/Netward/config.toml`
  - other systems: `$XDG_CONFIG_HOME/netward/config.toml` or `~/.config/netward/config.toml`

A missing or damaged configuration file never prevents startup: defaults are used and a message is shown.

## Export formats

- **CSV**: `ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner`. `alive` is `true`, `false` or `error` (host not verified because of resource exhaustion). Ports are separated by `;`.
- **JSON**: an array of objects, with every value collected for each host.
- **TXT**: one line per host, meant for reading; missing fields are omitted, so use CSV or JSON for automated processing.

## How hosts are detected

Netward considers a host alive if it answers an ICMP ping (without administrator privileges; if the socket is not available it tries a TCP connection instead). For alive hosts it then collects the hostname, ports and banners.

## Known limitations

- **Detection relies on ping.** A host that does not answer ping, for example because of a firewall, is reported as dead even if it has open ports. On Wi-Fi many phones answer late or not at all: try `-t 2000`. The number of hosts found may vary from one scan to the next.
- **IPv4 only.**
- **Local network permission (macOS).** The first time you scan from the app, macOS asks whether Netward may access the local network. Allow it, or scans will find nothing (you can change it later in System Settings > Privacy & Security > Local Network).
- **MAC address and vendor on macOS 27.** Apple restricts reading other hosts' MAC addresses to programs holding a special entitlement. Netward does not have it, so the MAC and Vendor columns stay empty on that version, even after allowing local network access (the command line hides them when empty). On other systems MAC lookup has not been verified.
- **Banners:** plain HTTP and services that speak first (SSH, FTP, SMTP...). HTTPS ports are not probed.
- **Scan time is dominated by the timeouts of hosts that do not answer.** A `/16` with a 1-second timeout and 200 hosts in parallel takes about five and a half minutes.
- **Open-file limit.** Netward raises the process limit up to 10240 and lowers its concurrency automatically if that is not enough, warning you. On a large network with a low limit the scan will be slower, but the results remain correct.

## What Netward sends

- An ICMP ping to every address (or, if the ICMP socket is unavailable, TCP connection attempts).
- A reverse DNS query for every alive host.
- A TCP connection attempt to each of the chosen ports.
- On ports found open: for HTTP ports (80, 8000, 8008, 8080, 8888) a `HEAD /` request with `User-Agent: netward`, **which is visible in server logs**; on other ports it only listens and sends no data.

Netward sends no data elsewhere and contains no telemetry. The only connections it makes are the scan itself, to the addresses you choose.

## Project layout

A Cargo workspace with three crates:

- `crates/core`: the library with the logic (target parsing, fetchers, concurrent scanner, export);
- `crates/cli`: the `netward` program;
- `crates/gui`: the `netward-gui` program, built on [egui](https://github.com/emilk/egui).

To develop: `make check` runs formatting, `clippy` with warnings as errors, and all tests. The specification is in `docs/SPEC.md` and the work status in `docs/TASKS.md` (both in Italian).

The project was written with the help of a local AI model, following the rules in `AGENTS.md`, with manual review and verification by the author.

## Ideas for future versions

NetBIOS and mDNS for names and MAC addresses, custom commands on a host (ssh, ping, open in browser), saved column widths, TCP-based detection for hosts that filter ping, HTTPS banners.

## License

Netward is free software, released under the **GNU General Public License, version 3 or later** (`GPL-3.0-or-later`). You may use, study, modify and redistribute it; modified versions you distribute must keep the same license and provide the source code. The full text is in the [LICENSE](LICENSE) file.

The network-card vendor database is derived from the IEEE's public OUI registry.
