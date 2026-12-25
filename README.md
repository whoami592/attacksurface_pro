# attacksurface_pro
# AttackSurface Intelligence Pro

```text
⠀⠀⢀⣴⣶⣿⣿⣷⡶⢤⡀⠀⠀⠀⠀⠀⠀⠀⠀⢀⡤⢶⣿⣿⣿⣿⣶⣄⠀⠀
⠀⢠⡿⠿⠿⠿⢿⣿⣿⣷⣦⡀⠀⠀⠀⠀⠀⠀⢀⣴⣾⣿⣿⡿⠿⠿⠿⠿⣦⠀
⠀⠀⠀⠀⠀⠀⠀⠈⠙⠿⣿⡿⠆⠀⠀⠀⠀⠰⣿⣿⠿⠋⠁⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⣀⣤⡤⠄⢤⣀⡈⢿⡄⠀⠀⠀⠀⢠⡟⢁⣠⡤⠠⠤⢤⣀⠀⠀⠀⠀
⠐⢄⣀⣼⢿⣾⣿⣿⣿⣷⣿⣆⠁⡆⠀⠀⢰⠈⢸⣿⣾⣿⣿⣿⣷⡮⣧⣀⡠⠀
⠰⠛⠉⠙⠛⠶⠶⠏⠷⠛⠋⠁⢠⡇⠀⠀⢸⡄⠈⠛⠛⠿⠹⠿⠶⠚⠋⠉⠛⠆
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣾⡇⠀⠀⢸⣷⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⠞⢻⠇⠀⠀⠘⡟⠳⡄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠰⣄⡀⠀⠀⣀⣠⡤⠞⠠⠁⠀⢸⠀⠀⠀⠀⡇⠀⠘⠄⠳⢤⣀⣀⠀⠀⣀⣠⠀
⠀⢻⣏⢻⣯⡉⠀⠀⠀⠀⠀⠒⢎⣓⠶⠶⣞⡱⠒⠀⠀⠀⠀⠀⢉⣽⡟⣹⡟⠀
⠀⠀⢻⣆⠹⣿⣆⣀⣀⣀⣀⣴⣿⣿⠟⠻⣿⣿⣦⣀⣀⣀⣀⣰⣿⠟⣰⡟⠀⠀
⠀⠀⠀⠻⣧⡘⠻⠿⠿⠿⠿⣿⣿⣃⣀⣀⣙⣿⣿⠿⠿⠿⠿⠟⢃⣴⠟⠀⠀⠀
⠀⠀⠀⠀⠙⣮⠐⠤⠀⠀⠀⠈⠉⠉⠉⠉⠉⠉⠁⠀⠀⠀⠤⠊⡵⠋⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠈⠳⡀⠀⠀⠀⠀⠀⠲⣶⣶⠖⠀⠀⠀⠀⠀⢀⠜⠁⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠈⠀⠀⠀⠀⠀⢀⣿⣿⡀⠀⠀⠀⠀⠀⠁⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⣿⣿⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⣿⣿⠃⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢿⡿⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
        AttackSurface Intelligence Pro  |  Coded by Cyber OTC
```

External attack surface inventory and monitoring for a domain. It discovers hosts, checks DNS, ports, TLS and web headers, scores the risk, and tracks changes between scans.

**Coded by Cyber OTC**

> **Authorized use only.** This tool actively connects to the target's hosts. Scan only domains you own or have written permission to assess.

## Features

- **DNS intelligence:** A, AAAA, MX, NS, TXT, SOA, CAA and DMARC records, with SPF, DMARC and CAA checks
- **Asset discovery:** certificate transparency logs (crt.sh), common subdomain names, your own host list and previously found hosts, with wildcard DNS filtering
- **Exposure monitoring:** TCP port checks, TLS certificate validity and expiry, HTTP security headers, server version disclosure and dangling CNAMEs
- **Risk scoring:** 0–100 per asset
- **Change tracking:** new assets, opened or closed ports and new findings, saved in SQLite
- **Reports:** HTML, JSON and CSV

## Requirements

- Python 3.9 or newer
- [dnspython](https://pypi.org/project/dnspython/)

## Installation

```bash
pip install dnspython
```

## Usage

```bash
# Scan a domain (asks you to type YES to confirm authorization)
python3 attacksurface_pro.py scan example.com

# Confirm authorization on the command line
python3 attacksurface_pro.py scan example.com --authorized

# Scan selected ports and add your own hostnames
python3 attacksurface_pro.py scan example.com --ports 22,80,443 --hosts-file hosts.txt

# Rescan every 24 hours
python3 attacksurface_pro.py scan example.com --authorized --watch 24

# Show saved results from the latest scan
python3 attacksurface_pro.py assets example.com
python3 attacksurface_pro.py changes example.com

# Use a different database (--db goes BEFORE the command)
python3 attacksurface_pro.py --db client.db scan example.com
```

Replace `example.com` with your own domain.

## Scan Options

| Option | Default | Description |
|---|---|---|
| `--authorized` | off | Confirms you own the domain or have written permission |
| `--hosts-file FILE` | none | Extra hostnames, one per line (out-of-scope names are skipped) |
| `--ports LIST` | built-in list | Comma-separated ports, e.g. `22,80,443` |
| `--workers N` | 20 | Parallel workers (1–50) |
| `--timeout SEC` | 1.5 | Port connection timeout |
| `--no-ct` | off | Skip the certificate transparency lookup |
| `--allow-private` | off | Also probe internal IPs that you own |
| `--watch HOURS` | off | Rescan repeatedly (minimum 1 hour) |
| `--out DIR` | `reports` | Report folder |

Global option: `--db FILE` (default `attacksurface.db`).

## Risk Levels

The highest-scoring finding counts fully and the others count at 40%. A HIGH finding sets a minimum score of 50, and a CRITICAL finding sets a minimum of 75.

| Score | Level |
|---|---|
| 75–100 | CRITICAL |
| 50–74 | HIGH |
| 25–49 | MEDIUM |
| 1–24 | LOW |
| 0 | NONE |

The overall domain score is the score of its riskiest asset.

## Output

Each scan writes `<domain>_<UTC time>.html`, `.json` and `.csv` to the report folder, and stores the result in the database.

## Limitations

- Only one IP address per host is probed (IPv4 first).
- TLS certificate checks run on port 443 only.
- Web checks run only on ports 80, 443, 8080 and 8443.
- Subdomain discovery may not find every host.
- An open port or a missing header is not proof of a vulnerability. Verify findings manually.

## Troubleshooting

| Problem | Solution |
|---|---|
| `Missing dependency` | Run `pip install dnspython` |
| `Invalid domain` | Enter `example.com`, without `http://` or a path |
| `Certificate log lookup failed` | crt.sh may be slow or unavailable; the scan continues with other sources |
| `No scans saved for this domain yet` | Run `scan` first, using the same `--db` file |
