# portscan.sh

Fast, concurrent pure-Bash TCP port scanner built on Bash `/dev/tcp` redirections.

## Features

- **Zero scanner dependencies**: Uses Bash `/dev/tcp` with GNU `timeout` and `wait -n` concurrency control.
- **Port state detection**: Classifies TCP ports as `open`, `closed`, or `filtered`.
- **Flexible target input**: Supports IPv4 addresses, IPv4 CIDR blocks (`/16`–`/32`), IPv4 last-octet ranges (e.g., `192.168.1.1-50`), IPv6 addresses (`::1` or `[::1]`), hostnames (`-4` / `-6` supported), comma/space-separated targets, and target files (`-iL`).
- **Flexible port selection**: Defaults to the top 100 common TCP ports, or accepts single ports, lists, ranges, `-p-` / `-p all` (`1-65535`), and `--top-ports N`.
- **Service lookup & banner grabbing**: Resolves TCP service names from `/etc/services` and optionally grabs banners (`-b`) via passive read with an HTTP `HEAD` fallback.
- **Multiple output formats**: Human-readable `table` (with auto TTY color), `json`, `csv`, `grep`, and `-q` quiet mode, with optional `-o` file output.
- **Clean signal handling**: Traps `INT`, `TERM`, and `EXIT` to stop active probes and remove temporary files.

## Requirements

- Bash 4.3+ (compiled with `--enable-net-redirections` for `/dev/tcp`)
- Coreutils / standard Linux utilities: `timeout`, `awk`, `getent`, `sort`, `tr`, `mktemp`, `date`
- Optional: `pkill` (for recursive child cleanup on interrupt), `/etc/services` (for service name lookup)

## Installation

```bash
git clone <your-repo-url>
cd portscanner
chmod +x portscan.sh
```

## Usage

```text
portscan.sh [OPTIONS] <target>...
```

### Target Options

| Option | Description |
| --- | --- |
| `<target>` | IPv4, IPv4 CIDR (`192.168.1.0/24`), IPv4 range (`192.168.1.1-50`), IPv6, or hostname (space- or comma-separated) |
| `-iL, --targets-file FILE` | Read targets from `FILE` (one per line, `#` comments ignored) |

### Port Selection

| Option | Description |
| --- | --- |
| `-p, --ports SPEC` | Single (`80`), list (`22,80,443`), range (`1-1024`), mixed (`22,80,8000-8100`), or all (`-p-` / `-p all`). Default: top 100 common ports |
| `--top-ports N` | Scan the top `N` common TCP ports (`1`–`100`) |

### Scan Options

| Option | Description |
| --- | --- |
| `-t, --timeout SEC` | Connect timeout in seconds (decimals supported, default: `1`) |
| `-j, --jobs N` | Maximum concurrent probes (default: `100`) |
| `-b, --banner` | Grab service banners on open ports |
| `-4` | Force IPv4 resolution for hostnames |
| `-6` | Force IPv6 resolution for hostnames |

### Output Options

| Option | Description |
| --- | --- |
| `-s, --show STATES` | States to display: `open` (default), `closed`, `filtered`, or `all` (comma-separated, e.g., `open,filtered`) |
| `-a, --all` | Shorthand for `--show all` |
| `-f, --format FMT` | Output format: `table` (default), `json`, `csv`, `grep` |
| `-o, --output FILE` | Write formatted output to `FILE` as well as stdout |
| `-q, --quiet` | Print only open ports (`port`, or `host:port` for multiple targets) |
| `--no-color` | Disable ANSI color output |
| `-h, --help` | Show help and exit |
| `-V, --version` | Show version and exit |

## Examples

Scan default top 100 ports on `localhost`:

```bash
./portscan.sh localhost
```

Scan specific ports and ranges with banner grabbing:

```bash
./portscan.sh -p 22,80,443,8000-8100 -b 127.0.0.1
```

Scan all 65,535 TCP ports with higher concurrency and a shorter timeout:

```bash
./portscan.sh -p- -j 200 -t 0.5 192.168.1.1
```

Scan a CIDR subnet and save JSON output:

```bash
./portscan.sh -p 22,80,443 -f json -o scan.json 192.168.1.0/24
```

Scan IPv6 loopback and print open ports in quiet mode:

```bash
./portscan.sh -q -p 1-1024 "[::1]"
```

## Disclaimer

Use this tool only against systems and networks you own or have explicit authorization to test.
