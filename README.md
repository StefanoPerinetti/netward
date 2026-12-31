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

## Download

Ready-made packages are on the [Releases page](https://github.com/StefanoPerinetti/netward/releases). Each archive contains `netward` (command line), `netward-gui` (graphical interface), the licences and these READMEs. Next to each archive there is a `.sha256` file to check the download.

| System | File |
|---|---|
| macOS (Apple silicon) | `Netward-<version>-macos-arm64.zip` |
| Windows (64-bit) | `Netward-<version>-windows-x86_64.zip` |
| Linux (64-bit) | `Netward-<version>-linux-x86_64.tar.gz` |

For an Intel Mac, build from source (see [Building](#building)).

**macOS.** Unzip, then drag `Netward.app` to Applications. The app is only *ad-hoc* signed, so on another Mac the first launch is blocked: **right-click > Open**, or run `xattr -cr Netward.app` in Terminal.

**Windows.** Unzip and run `netward-gui.exe`. The programs are not signed, so SmartScreen may show "Windows protected your PC": click **More info**, then **Run anyway**. The command-line program runs from PowerShell: `.\netward.exe 192.168.1.0/24`.

**Linux.** Extract with `tar xzf Netward-*-linux-x86_64.tar.gz`, then run `./netward-gui` or `./netward`. To add Netward to the applications menu and the dock, run `./install-desktop.sh` from the extracted folder (it only writes in your home folder; `./install-desktop.sh --uninstall` removes it). The package is built on Ubuntu 22.04, so it needs a system at least as recent as that (glibc 2.35). The graphical interface uses the usual desktop libraries (X11 or Wayland, OpenGL, xkbcommon), normally already installed; on a minimal Debian or Ubuntu system:

```bash
sudo apt install libxkbcommon0 libwayland-client0 libx11-6 libxcursor1 libxrandr2 libxi6 libgl1
```

The save dialog of the graphical interface uses the desktop portal (`xdg-desktop-portal`), present on the common desktop distributions.

To check a download: `sha256sum -c <file>.sha256` (Linux), `shasum -a 256 -c <file>.sha256` (macOS), or `Get-FileHash <file> -Algorithm SHA256` in PowerShell (Windows) and compare with the `.sha256` file.

## Building

You need a recent version of Rust (`rustc --version`; install it with [rustup](https://rustup.rs)).

```bash
git clone https://github.com/StefanoPerinetti/netward.git netward
cd netward
cargo build --release
```

The programs end up in `target/release/`: `netward` (command line) and `netward-gui` (graphical interface).

Netward is developed on macOS and has been tested on macOS (Apple silicon), Windows 11 and Ubuntu 26.04 LTS. Other systems and distributions should work but have not been verified.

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
| `--no-tcp-probe` | do not use TCP connections to recognise hosts (ICMP ping only) | off |
| `--probe-ports PORTS` | ports used to recognise alive hosts | `80,443,22,445,139,135,3389,53,8080,5900,62078` |
| `--retries N` | extra attempts for hosts that do not answer | `2` |
| `--retry-timeout MS` | timeout of the extra attempts | `3000` |
| `--no-arp` | do not use the ARP table to recognise hosts | off |
| `--arp-file FILE` | use this ARP table (output of `arp -an` or `/proc/net/arp`) instead of the system's; `-` reads it from standard input | – |
| `-o`, `--output FILE` | save the results; the format is deduced from the extension | – |
| `--format csv\|json\|txt` | export format | from the extension |
| `--show-dead` | also show dead hosts and hosts with errors | off |
| `-q`, `--quiet` | no progress bar and no warnings | off |
| `--lang CODE` | language of messages and help (`en`, `it`); the `NETWARD_LANG` variable does the same | system language |

The table goes to stdout; the progress bar, the summary and errors go to stderr. Exit codes: `0` success, `1` error, `2` invalid arguments, `130` interrupted with Ctrl-C (partial results are still printed and saved).

For CIDR blocks smaller than /31, the network and broadcast addresses are excluded. A scan is limited to 1,048,576 addresses.

## Graphical interface

Run `netward-gui`, type the first and last address (or a CIDR block in the first field, leaving the second empty) and press **Start**. The table fills in as the scan progresses. The interface follows the system language (see [Languages](#languages)).

- Click a column header to sort (IP addresses sort numerically).
- **Only alive hosts** and the **Search** field filter the rows; the **Columns** menu shows or hides columns (Banner is hidden at first).
- **File > Export...** saves to CSV, JSON or TXT (the **Browse...** button opens the system save dialog); **Tools > Preferences...** sets the language, timeout, threads, ports and the host-detection options for later scans.
- Preferences, the last addresses used and the visible columns are saved to:
  - macOS: `~/Library/Application Support/Netward/config.toml`
  - other systems: `$XDG_CONFIG_HOME/netward/config.toml` or `~/.config/netward/config.toml`

A missing or damaged configuration file never prevents startup: defaults are used and a message is shown.

## Export formats

- **CSV**: `ip,alive,rtt_ms,hostname,open_ports,mac,vendor,banner`. `alive` is `true`, `false` or `error` (host not verified because of resource exhaustion). Ports are separated by `;`.
- **JSON**: an array of objects, with every value collected for each host.
- **TXT**: one line per host, meant for reading; missing fields are omitted, so use CSV or JSON for automated processing.

## How hosts are detected

Netward considers a host alive if at least one of these signals arrives:

1. **ICMP ping** (without administrator privileges).
2. **TCP connection** to one of the detection ports (`--probe-ports`), in parallel with the ping: an open port and a refused connection both prove the host is there.
3. **ARP table**: a host that drops ICMP and TCP (many Windows PCs, TVs, phones in standby) still answers ARP; if the system holds a complete entry for that address, the host is present.

A host that does not answer is retried (`--retries`, 2 times by default) with a longer timeout (`--retry-timeout`), because phones and tablets in standby often answer only on the second or third attempt. For alive hosts it then collects the hostname, MAC address, vendor, ports and banners.

The RTT shown for hosts recognised only through the ARP table (usually about 1000 ms) is the time after which they were recognised, not a real network latency.

Detection is designed for people who look for free addresses: it prefers to report one host too many rather than declare a busy address free.

## Known limitations

- **Hosts that answer nothing.** A device that is off or in deep sleep, answering neither ICMP, nor TCP, nor ARP, is reported as free. On Wi-Fi some phones answer only now and then: if one is missing, try `--retries 4` or `-t 2000`. The number of hosts found may vary slightly from one scan to the next.
- **The ARP table can be stale.** A host that has just been switched off may stay in the system table for a few minutes and still be reported alive. It only works for hosts on the same local network.
- **IPv4 only.**
- **Local network permission (macOS).** The first time you scan from the app, macOS asks whether Netward may access the local network. Allow it, or scans will find nothing (you can change it later in System Settings > Privacy & Security > Local Network).
- **ARP table on macOS 27.** Apple has restricted reading the ARP table: a program without a recognised identity (such as Netward built from source) sees it empty, so ARP-based detection and the MAC and Vendor columns do not work. The same applies to the programs it launches. Workaround: from Terminal, pipe the table in: `arp -an | netward 192.168.1.0/24 --arp-file -`. (Or save it with `arp -an > /tmp/arp.txt` and use `--arp-file /tmp/arp.txt`.) For the table to contain the hosts, run a scan first so the system has learned them. Verified: on macOS 26, Windows and Linux the table is read without problems.
- **Private MAC addresses.** iPhones, iPads and many Macs use a random address for each network: the Vendor column shows `(private/random MAC)` (translated into the interface language) because the manufacturer cannot be derived. Exported files always contain the English text `(private/random MAC)`.
- **Banners:** plain HTTP and services that speak first (SSH, FTP, SMTP...). HTTPS ports are not probed.
- **Scan time is dominated by the timeouts of hosts that do not answer.** With the default values a free address costs about 7 seconds (1 + 3 + 3, because of the extra attempts): a `/24` takes about 15 seconds; a `/16` with 200 hosts in parallel takes about 40 minutes, reduced to about five and a half minutes with `--retries 0`.
- **Open-file limit.** Netward raises the process limit up to 10240 and lowers its concurrency automatically if that is not enough, warning you. On a large network with a low limit the scan will be slower, but the results remain correct.

## What Netward sends

- An ICMP ping to every address and, in parallel, TCP connections to the detection ports (accepted or refused, no data sent); for hosts that do not answer, up to 2 extra attempts.
- A read of the system ARP table (macOS: `/usr/sbin/arp -an`; Linux: `/proc/net/arp`; Windows: `ARP.EXE -a`).
- A reverse DNS query for every alive host.
- A TCP connection attempt to each of the chosen ports.
- On ports found open: for HTTP ports (80, 8000, 8008, 8080, 8888) a `HEAD /` request with `User-Agent: netward`, **which is visible in server logs**; on other ports it only listens and sends no data.

Netward sends no data elsewhere and contains no telemetry. The only connections it makes are the scan itself, to the addresses you choose.

## Languages

Netward speaks **English** and **Italian**, in both the graphical interface and the command-line program. The language is chosen automatically from the system settings; you can force it with `--lang en` (or the `NETWARD_LANG` variable) on the command line, and from **Tools > Preferences > Language** in the graphical interface. Exported files (CSV, JSON, TXT) are the same in every language.

More languages are welcome, and you do not need to know Rust: a translation is one text file. See [docs/TRANSLATING.md](docs/TRANSLATING.md). Known limits: the error messages of the command-line parser (for example an unknown option) are always in English, and the graphical interface can currently display only languages written in the Latin, Cyrillic or Greek alphabets.

## Project layout

A Cargo workspace with three crates:

- `crates/core`: the library with the logic (target parsing, fetchers, concurrent scanner, export);
- `crates/cli`: the `netward` program;
- `crates/gui`: the `netward-gui` program, built on [egui](https://github.com/emilk/egui).

To develop: `make check` runs formatting, `clippy` with warnings as errors, and all tests. The specification is in `docs/SPEC.md` and the work status in `docs/TASKS.md` (both in Italian).

The project was written with the help of a local AI model, following the rules in `AGENTS.md`, with manual review and verification by the author.

## Ideas for future versions

NetBIOS and mDNS for names and standby devices, custom commands on a host (ssh, ping, open in browser), saved column widths, HTTPS banners, more interface languages.

## License

Netward is free software, released under the **GNU General Public License, version 3 or later** (`GPL-3.0-or-later`). You may use, study, modify and redistribute it; modified versions you distribute must keep the same license and provide the source code. The full text is in the [LICENSE](LICENSE) file.

The network-card vendor database is derived from the IEEE's public OUI registry.
