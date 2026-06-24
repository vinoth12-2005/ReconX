# ReconX — Advanced Cybersecurity Reconnaissance Platform
# Terminal Edition

```
 ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗██╗  ██╗
 ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║╚██╗██╔╝
 ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║ ╚███╔╝ 
 ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║ ██╔██╗ 
 ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██╔╝ ██╗
 ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═╝
```

A **production-quality terminal reconnaissance framework** for authorized security assessments.  
Built in Python with a modular plugin architecture, rich TUI output, and persistent scan storage.

---

## ⚡ Features

| Module | Description |
|--------|-------------|
| **Subdomain Enumeration** | crt.sh CT logs, HackerTarget, Anubis-DB, DNS brute-force (custom wordlists) |
| **Live Host Detection** | HTTP/HTTPS probing, SSL info, server headers, titles, redirects |
| **Port Scanning** | nmap integration + socket fallback; quick/common/full/custom profiles |
| **Technology Detection** | Fingerprints 50+ technologies: servers, frameworks, CMS, CDN, analytics |
| **Vulnerability Scanning** | Missing headers, CORS, info disclosure, exposed admin panels, SSL issues |
| **DNS Enumeration** | A/AAAA/MX/NS/TXT/SOA/CAA, zone transfer attempt, SPF/DMARC audit |
| **WHOIS Lookup** | Full registrar, dates, nameservers, contact info |
| **Report Generation** | HTML, PDF, JSON, CSV — saved to `~/.reconx/reports/` |
| **Scan History** | SQLite-backed persistent storage; search, view, delete, re-export |
| **Interactive REPL** | prompt-toolkit shell with history, auto-complete, auto-suggest |

---

## 🚀 Installation

### Quick Install (recommended)

```bash
git clone https://github.com/your-repo/reconx.git
cd reconx
bash install.sh
```

### Manual Install

```bash
# Create virtualenv
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Install reconx
pip install -e .

# Optional: install nmap for best port scanning
sudo apt install nmap          # Debian/Ubuntu
sudo dnf install nmap          # Fedora/RHEL
sudo pacman -S nmap            # Arch
```

---

## 📖 Usage

### Full Scan Pipeline

```bash
# Quick scan (recommended starting point)
reconx scan example.com

# Full scan with PDF report
reconx scan example.com --scan-type full --format pdf

# Passive only (no brute-force)
reconx scan example.com --scan-type passive

# Custom ports + JSON output
reconx scan example.com --scan-type custom --port-range 80,443,8080-9000 --format json

# Skip specific phases
reconx scan example.com --skip-ports --skip-tech
```

### Individual Modules

```bash
# Subdomain enumeration
reconx subdomains example.com
reconx subdomains example.com --passive
reconx subdomains example.com -w /path/to/wordlist.txt

# Live host detection
reconx live example.com api.example.com shop.example.com

# Port scanning
reconx ports example.com
reconx ports example.com -t full
reconx ports example.com -t custom -p 80,443,8000-9000

# Technology detection
reconx tech example.com api.example.com

# Vulnerability scan
reconx vulns example.com -o findings.json

# DNS enumeration
reconx dns example.com

# WHOIS lookup
reconx whois example.com
```

### Scan History

```bash
# List recent scans
reconx history list
reconx history list --status completed

# View scan details
reconx history show abc12345

# Export a past scan
reconx history export abc12345 --format pdf

# Delete a scan
reconx history delete abc12345
```

### Report Generation

```bash
# Re-generate report for a scan
reconx report abc12345 --format html
reconx report abc12345 --format all   # generates all 4 formats
```

### Interactive Mode

```bash
# Launch interactive REPL shell
reconx interactive
```

---

## 📁 Project Structure

```
moster_recon/
├── reconx.py               # CLI entry point
├── requirements.txt
├── setup.cfg
├── install.sh
└── reconx/
    ├── cli.py              # Click command group
    ├── core/
    │   ├── banner.py       # UI helpers
    │   ├── auth_check.py   # Authorization prompt
    │   └── database.py     # SQLite persistence
    ├── modules/
    │   ├── subdomain_enum.py
    │   ├── live_hosts.py
    │   ├── port_scanner.py
    │   ├── tech_detect.py
    │   ├── vuln_scanner.py
    │   ├── dns_enum.py
    │   └── reporter.py
    └── commands/
        ├── scan.py         # Full pipeline
        ├── subdomains.py
        ├── live.py
        ├── ports.py
        ├── tech.py
        ├── vulns.py
        ├── dns.py
        ├── whois.py
        ├── history.py
        ├── report.py
        └── interactive.py
```

---

## 📂 Data Storage

All data is stored locally in `~/.reconx/`:

```
~/.reconx/
├── reconx.db      # SQLite database with all scan history
└── reports/       # Generated reports (HTML, PDF, JSON, CSV)
```

---

## ⚠️ Legal Disclaimer

> **Only use ReconX on domains and systems you own or have explicit written authorization to test.**
>
> Unauthorized scanning is illegal under the Computer Fraud and Abuse Act (CFAA),
> Computer Misuse Act (CMA), and equivalent laws globally.
> The developers are not responsible for misuse.

ReconX requires authorization confirmation before every scan. Use `--no-confirm` only on your own infrastructure.

---

## 🛠 Requirements

- Python 3.9+
- nmap (optional, strongly recommended for port scanning)
- Linux/macOS (Windows untested)

---

## 📜 License

MIT License — see LICENSE file.
