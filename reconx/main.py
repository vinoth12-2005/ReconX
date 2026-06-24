import os
import sys
import time
import socket
import datetime
import concurrent.futures
import re
import ssl
from pathlib import Path
from urllib.parse import urljoin, urlparse, urlencode

try:
    import requests
    import dns.resolver
    import whois
    from Wappalyzer import Wappalyzer, WebPage
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.prompt import Prompt, IntPrompt
    from rich.progress import Progress, SpinnerColumn, TextColumn
except ImportError:
    print("Missing requirements. Please run: pip install requests dnspython python-whois rich python-Wappalyzer")
    sys.exit(1)

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

console = Console()
REPORTS_DIR = Path.home() / ".reconx" / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

BANNER = r"""
 ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗██╗  ██╗
 ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║╚██╗██╔╝
 ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║ ╚███╔╝ 
 ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║ ██╔██╗ 
 ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██╔╝ ██╗
 ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═╝
"""

MENU_OPTIONS = [
    ("Full Recon Scan",          "All phases: subdomains → live → ports → tech → vulns"),
    ("Subdomain Enumeration",    "Active + brute-force subdomain discovery with IP resolution"),
    ("Live Host Detection",      "Check which hosts are up (HTTP/HTTPS probe)"),
    ("Port Scanning & Services", "Common/Extended ports + banner grabbing + service version"),
    ("Technology Detection",     "Scan ALL active subdomains for tech stack + versions"),
    ("Vulnerability Scan",       "Headers, CORS, SSL, exposed files, open redirect & more"),
    ("DNS Enumeration",          "Query A, AAAA, MX, NS, TXT, CNAME, SOA records"),
    ("WHOIS Lookup",             "Domain registration and ownership info"),
    ("Google Dorking Helper",    "Show titled dork methods + ready-to-use Google URLs"),
    ("GitHub Repository Search", "Search GitHub for public repos, leaks, source code"),
    ("Endpoint & Param Finder",  "Deep crawl all subdomains for endpoints + params + =? URLs"),
    ("Clear Screen",             "Clear the terminal screen"),
    ("Exit",                     "Quit ReconX"),
]

def print_banner():
    os.system("clear")
    console.print(BANNER, style="bold cyan")
    console.print(Panel(
        "  [bold white]Advanced Cybersecurity Reconnaissance Platform v2.0.0[/]\n"
        "  [bold red]⚠  Use only on domains you own or are authorized to test.[/]",
        border_style="cyan"
    ))

def print_menu():
    table = Table(show_header=True, header_style="bold cyan", border_style="cyan")
    table.add_column("No.", justify="right", style="bold yellow")
    table.add_column("Tool", style="bold white")
    table.add_column("Description", style="dim")
    for i, (name, desc) in enumerate(MENU_OPTIONS, 1):
        table.add_row(f"[{i}]", name, desc)
    console.print(table)

def clean_domain(raw):
    """Strip protocol, path, query, and port from any URL input."""
    raw = raw.strip().lower()
    if '://' in raw:
        raw = raw.split('://')[1]   # remove https:// or http://
    raw = raw.split('/')[0]         # remove path
    raw = raw.split('?')[0]         # remove query string
    raw = raw.split('#')[0]         # remove fragment
    raw = raw.split(':')[0]         # remove port
    return raw.strip()

def save_report(domain, module_name, content):
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    # Sanitize domain: replace any non-alphanumeric chars with underscore
    safe_domain = re.sub(r'[^a-zA-Z0-9_\-]', '_', domain)
    filepath = REPORTS_DIR / f"reconx_{safe_domain}_{module_name}_{ts}.txt"
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(f"ReconX Report - {module_name.upper()}\nTarget: {domain}\nDate: {ts}\n\n")
        f.write(content)
    console.print(f"\n[bold green]✓ Report saved to: {filepath}[/]")

def check_auth(domain):
    ans = Prompt.ask(f"\n[bold red]Are you authorized to scan {domain}? (y/n)[/]")
    return ans.lower() == 'y'

def resolve_ip(h):
    try:
        return socket.gethostbyname(h)
    except:
        return None

def get_active_subdomains(domain):
    """Passive + optional active brute-force sub-finder returning {subdomain: ip}"""
    subs = set()
    try:
        r = requests.get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=10)
        if r.status_code == 200:
            for entry in r.json():
                for name in entry['name_value'].split('\n'):
                    name = name.replace('*.', '').strip()
                    if name.endswith(domain): subs.add(name)
    except: pass
    try:
        r = requests.get(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=10)
        if r.status_code == 200:
            for line in r.text.split('\n'):
                if ',' in line: subs.add(line.split(',')[0])
    except: pass
    resolved = {}
    def resolve(s):
        ip = resolve_ip(s)
        return s, ip
    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as ex:
        for s, ip in ex.map(resolve, list(subs)):
            if ip: resolved[s] = ip
    return resolved


# ─── SCAN SUBDOMAINS ───────────────────────────────────────────────
def scan_subdomains(domain):
    console.print(f"\n[bold cyan]Subdomain Enumeration Mode:[/]")
    console.print("  [1] Active Finder (Passive + DNS resolution)")
    console.print("  [2] Full Finder (Passive + Brute-force + DNS resolution)")
    sub_choice = IntPrompt.ask("Select mode", default=1)
    console.print(f"\n[cyan]🔍 Enumerating subdomains for {domain}...[/]")
    subs = set()
    try:
        r = requests.get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=10)
        if r.status_code == 200:
            for entry in r.json():
                for name in entry['name_value'].split('\n'):
                    name = name.replace('*.', '').strip()
                    if name.endswith(domain): subs.add(name)
    except: pass
    try:
        r = requests.get(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=10)
        if r.status_code == 200:
            for line in r.text.split('\n'):
                if ',' in line: subs.add(line.split(',')[0])
    except: pass
    if sub_choice == 2:
        console.print("[cyan]🔍 Brute-forcing common subdomains...[/]")
        prefixes = ["www","mail","ftp","admin","blog","cpanel","webmail","ns1","ns2","ns3","ns4",
            "pop","smtp","dev","test","staging","api","vpn","secure","shop","status","git",
            "jenkins","gitlab","jira","wiki","portal","support","billing","app","docs",
            "monitor","mysql","db","auth","login","register","signup","dashboard","m",
            "mobile","beta","old","new","prod","backup","cdn","static","assets","media"]
        def brute(prefix):
            sub = f"{prefix}.{domain}"
            try:
                socket.gethostbyname(sub)
                return sub
            except: return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=30) as ex:
            for b in ex.map(brute, prefixes):
                if b: subs.add(b)
    console.print("[cyan]🔍 Resolving IPs...[/]")
    resolved = {}
    def resolve(s):
        ip = resolve_ip(s)
        return s, ip
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        for s, ip in ex.map(resolve, list(subs)):
            if ip: resolved[s] = ip
    table = Table(title="Active Subdomains", border_style="cyan")
    table.add_column("Subdomain", style="green")
    table.add_column("IP Address", style="yellow")
    report_lines = []
    for s, ip in sorted(resolved.items()):
        table.add_row(s, ip)
        report_lines.append(f"{s} - {ip}")
    console.print(table)
    console.print(f"\n[bold green]Total Active Subdomains: {len(resolved)}[/]")
    return list(resolved.keys()), "\n".join(report_lines)

# ─── LIVE HOST DETECTION ───────────────────────────────────────────
def scan_live_hosts(hosts, domain=None):
    """Probe given hosts. If domain is provided, auto-discover subdomains and add them."""
    all_hosts = list(set(hosts))
    if domain:
        console.print(f"[cyan]🔍 Auto-discovering subdomains of {domain} for live check...[/]")
        resolved = get_active_subdomains(domain)
        for sub in resolved:
            if sub not in all_hosts:
                all_hosts.append(sub)
    console.print(f"\n[cyan]🔍 Checking live status for {len(all_hosts)} host(s)...[/]")
    live = []
    report_lines = []
    def check(h):
        for proto in ['https','http']:
            try:
                r = requests.get(f"{proto}://{h}", timeout=5, verify=False)
                return (h, proto, r.status_code, r.headers.get('Server',''))
            except: pass
        return (h, None, 'Dead', '')
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        results = list(ex.map(check, all_hosts))
    table = Table(title=f"Live Host Status ({len(all_hosts)} hosts scanned)", border_style="cyan")
    table.add_column("Host", style="white")
    table.add_column("Protocol", style="cyan")
    table.add_column("Status", style="green")
    table.add_column("Server", style="dim")
    dead_count = 0
    for h, p, s, srv in sorted(results, key=lambda x: (x[1] is None, x[0])):
        if p:
            live.append(h)
            status_color = "green" if str(s).startswith('2') else "yellow" if str(s).startswith('3') else "red"
            table.add_row(h, p, f"[{status_color}]{s}[/{status_color}]", srv[:40])
            report_lines.append(f"{h} - {p} - {s} - {srv}")
        else:
            dead_count += 1
            table.add_row(h, "-", "[dim]Dead[/dim]", "")
            report_lines.append(f"{h} - Dead")
    console.print(table)
    console.print(f"[bold green]✓ Live: {len(live)}[/]  [dim]Dead: {dead_count}[/dim]")
    return live, "\n".join(report_lines)


# ─── PORT SCANNING & SERVICE ENUMERATION ──────────────────────────
PORT_SERVICES = {
    21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",143:"IMAP",
    443:"HTTPS",445:"SMB",993:"IMAPS",995:"POP3S",3306:"MySQL",3389:"RDP",5432:"PostgreSQL",
    6379:"Redis",8080:"HTTP-Alt",8443:"HTTPS-Alt",27017:"MongoDB",2181:"Zookeeper",
    9200:"Elasticsearch",11211:"Memcached",5900:"VNC",4444:"Metasploit",1433:"MSSQL",
    1521:"Oracle",2375:"Docker",9092:"Kafka",5672:"RabbitMQ",8888:"Jupyter",
    8500:"Consul",4848:"GlassFish",7001:"WebLogic"
}

def scan_ports(hosts):
    console.print(f"\n[bold cyan]Port Scan Mode:[/]")
    console.print("  [1] Common (15 ports - fast)")
    console.print("  [2] Extended (80 ports + banner grabbing)")
    port_choice = IntPrompt.ask("Select mode", default=1)
    if port_choice == 2:
        ports = [21,22,23,25,53,69,80,88,110,111,119,123,135,139,143,389,443,445,465,
            500,514,587,636,873,993,995,1025,1080,1433,1434,1521,1723,2049,2082,2083,
            2181,2375,2376,3000,3128,3306,3389,3690,4369,4444,4848,5000,5432,5672,
            5900,5984,6379,6443,7001,8000,8008,8080,8081,8443,8500,8888,9000,9092,
            9200,9300,9418,9999,11211,27017,27018,50000]
    else:
        ports = [21,22,23,25,53,80,110,143,443,445,3306,3389,5432,8080,8443]

    console.print(f"\n[cyan]🔍 Scanning {len(ports)} ports on {len(hosts)} host(s)...[/]")
    open_ports = []
    report_lines = []

    def check_port(host_port):
        h, p = host_port
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(1.5)
                if sock.connect_ex((h, p)) != 0:
                    return None
            # Banner grabbing
            banner = PORT_SERVICES.get(p, "Unknown")
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s2:
                    s2.settimeout(2)
                    s2.connect((h, p))
                    if p in [80, 8080, 8000, 8081]:
                        s2.sendall(b"HEAD / HTTP/1.0\r\nHost: " + h.encode() + b"\r\n\r\n")
                    elif p == 22:
                        pass  # SSH sends banner on connect
                    else:
                        s2.sendall(b"\r\n")
                    raw = s2.recv(512).decode('utf-8', errors='ignore').strip()
                    if raw:
                        # Extract server header or first meaningful line
                        srv = re.search(r'(?i)Server:\s*([^\r\n]+)', raw)
                        if srv:
                            banner = srv.group(1).strip()[:60]
                        else:
                            first = raw.split('\n')[0].strip()[:60]
                            if first: banner = first
            except: pass
            return h, p, banner
        except: return None

    tasks = [(h, p) for h in hosts for p in ports]
    with concurrent.futures.ThreadPoolExecutor(max_workers=40) as ex:
        results = [r for r in ex.map(check_port, tasks) if r]

    table = Table(title="Open Ports & Service Enumeration", border_style="cyan")
    table.add_column("Host", style="white")
    table.add_column("Port", style="yellow")
    table.add_column("Service", style="cyan")
    table.add_column("Banner", style="green")
    for h, p, b in sorted(results, key=lambda x: x[1]):
        svc = PORT_SERVICES.get(p, "Unknown")
        open_ports.append((h, p))
        table.add_row(h, str(p), svc, b)
        report_lines.append(f"{h}:{p} [{svc}] - {b}")
    console.print(table)
    return open_ports, "\n".join(report_lines)


# ─── TECHNOLOGY DETECTION (ALL SUBDOMAINS) ────────────────────────
def scan_tech(domain_input):
    import warnings
    warnings.filterwarnings("ignore")
    # Accept domain name and auto-find all active subdomains
    console.print(f"\n[cyan]🔍 Finding all active subdomains of {domain_input} for tech scan...[/]")
    resolved = get_active_subdomains(domain_input)
    all_hosts = list(resolved.keys())
    if not all_hosts:
        all_hosts = [domain_input]
    else:
        console.print(f"[green]Found {len(all_hosts)} active subdomains. Scanning tech for each...[/]")
    try:
        wappalyzer = Wappalyzer.latest()
    except Exception as e:
        console.print(f"[red]Wappalyzer init failed: {e}[/]"); return ""
    report_lines = []
    for h in all_hosts[:20]:
        for proto in ["https", "http"]:
            try:
                webpage = WebPage.new_from_url(f"{proto}://{h}", verify=False)
                tech_data = wappalyzer.analyze_with_versions_and_categories(webpage)
                if not tech_data: continue
                results = {}
                for t_name, details in tech_data.items():
                    ver = details.get('versions', [])
                    display = f"{t_name} ({ver[0]})" if ver else t_name
                    for cat in details.get('categories', ['Other']):
                        results.setdefault(cat, []).append(display)
                table = Table(title=f"[cyan]{h}[/] ({proto.upper()})", border_style="cyan")
                table.add_column("Category", style="green")
                table.add_column("Technology (Version)", style="yellow")
                report_lines.append(f"\nHost: {h}")
                for cat, t_list in sorted(results.items()):
                    t_str = ", ".join(t_list)
                    table.add_row(cat, t_str)
                    report_lines.append(f"  {cat}: {t_str}")
                console.print(table)
                break
            except: continue
    return "\n".join(report_lines)

# ─── VULNERABILITY SCANNING ───────────────────────────────────────
SENSITIVE_PATHS = [
    ".env",".git/HEAD",".git/config","wp-config.php","config.json","backup.sql",
    "robots.txt","sitemap.xml","admin/","phpinfo.php","server-status",".htaccess",
    "api/v1/","swagger.json","api-docs","graphql","config.php","settings.py",
    "package.json","composer.json","Dockerfile",".travis.yml","config.yml",
    "credentials.json","secrets.json",".bash_history","id_rsa","id_rsa.pub"
]
SECURITY_HEADERS = {
    'Strict-Transport-Security': 'Missing HSTS (MitM risk)',
    'X-Frame-Options': 'Missing X-Frame-Options (Clickjacking)',
    'Content-Security-Policy': 'Missing CSP (XSS risk)',
    'X-Content-Type-Options': 'Missing X-Content-Type-Options (MIME sniff)',
    'Referrer-Policy': 'Missing Referrer-Policy (Info leak)',
    'Permissions-Policy': 'Missing Permissions-Policy'
}

def scan_vulns(hosts):
    console.print(f"\n[cyan]🔍 Deep vulnerability scan on {len(hosts)} host(s)...[/]")
    report_lines = []
    table = Table(title="Vulnerability Assessment", border_style="red")
    table.add_column("Host", style="white", max_width=30)
    table.add_column("Vulnerability", style="red")
    table.add_column("Sev", style="bold yellow")

    for h in hosts[:15]:
        # Header + CORS + info disclosure
        try:
            r = requests.get(f"https://{h}", timeout=5, verify=False)
            for hdr, msg in SECURITY_HEADERS.items():
                if hdr not in r.headers:
                    table.add_row(h, msg, "Low")
                    report_lines.append(f"{h} - {msg} (Low)")
            cors = r.headers.get("Access-Control-Allow-Origin","")
            if cors == "*":
                table.add_row(h, "CORS Wildcard (*)", "Medium")
                report_lines.append(f"{h} - CORS Wildcard (Medium)")
            srv = r.headers.get("Server","")
            if srv:
                table.add_row(h, f"Server Banner: {srv[:40]}", "Info")
                report_lines.append(f"{h} - Server Banner: {srv} (Info)")
            xpow = r.headers.get("X-Powered-By","")
            if xpow:
                table.add_row(h, f"X-Powered-By disclosed: {xpow[:30]}", "Info")
                report_lines.append(f"{h} - X-Powered-By: {xpow} (Info)")
            # Open redirect check
            try:
                rd = requests.get(f"https://{h}/?redirect=https://evil.com", timeout=3, verify=False, allow_redirects=False)
                if rd.status_code in [301,302,303,307,308]:
                    loc = rd.headers.get("Location","")
                    if "evil.com" in loc:
                        table.add_row(h, "Open Redirect Detected!", "High")
                        report_lines.append(f"{h} - Open Redirect (High)")
            except: pass
        except: pass

        # SSL check
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((h, 443), timeout=3) as sock:
                with ctx.wrap_socket(sock, server_hostname=h) as ssock:
                    proto = ssock.version()
                    if proto in ["TLSv1","TLSv1.1"]:
                        table.add_row(h, f"Weak TLS: {proto}", "Medium")
                        report_lines.append(f"{h} - Weak TLS: {proto} (Medium)")
        except Exception:
            table.add_row(h, "No HTTPS / SSL failed", "Low")
            report_lines.append(f"{h} - No HTTPS (Low)")

        # Sensitive path exposure
        def chk(path):
            try:
                resp = requests.get(f"https://{h}/{path}", timeout=3, verify=False, allow_redirects=False)
                if resp.status_code == 200 and len(resp.text) > 0:
                    sev = "High" if path in [".env",".git/HEAD",".git/config","wp-config.php","config.json","backup.sql","id_rsa","credentials.json","secrets.json"] else "Medium"
                    return path, sev
            except: pass
            return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=15) as ex:
            for res in ex.map(chk, SENSITIVE_PATHS):
                if res:
                    path, sev = res
                    table.add_row(h, f"Exposed: /{path}", sev)
                    report_lines.append(f"{h} - Exposed /{path} ({sev})")

    console.print(table)
    return "\n".join(report_lines)


# ─── DNS ENUMERATION ──────────────────────────────────────────────
def scan_dns(domain):
    console.print(f"\n[cyan]🔍 DNS Enumeration for {domain}...[/]")
    records = ['A','AAAA','MX','NS','TXT','CNAME','SOA']
    report_lines = []
    table = Table(title=f"DNS Records ({domain})", border_style="cyan")
    table.add_column("Type", style="yellow")
    table.add_column("Value", style="white")
    res = dns.resolver.Resolver()
    res.timeout = 5
    for rtype in records:
        try:
            for ans in res.resolve(domain, rtype):
                table.add_row(rtype, str(ans))
                report_lines.append(f"[{rtype}] {ans}")
        except: pass
    console.print(table)
    return "\n".join(report_lines)

# ─── WHOIS ────────────────────────────────────────────────────────
def scan_whois(domain):
    console.print(f"\n[cyan]🔍 WHOIS Lookup for {domain}...[/]")
    try:
        w = whois.whois(domain)
        report_lines = []
        table = Table(title="WHOIS Data", border_style="cyan")
        table.add_column("Key", style="yellow")
        table.add_column("Value", style="white")
        for k, v in w.items():
            if v:
                table.add_row(k, str(v)[:80])
                report_lines.append(f"{k}: {v}")
        console.print(table)
        return "\n".join(report_lines)
    except Exception as e:
        console.print(f"[red]WHOIS failed: {e}[/]"); return ""

# ─── GOOGLE DORKING ───────────────────────────────────────────────
DORKS = [
    ("🗂️  Directory Listing",      "{d} intitle:\"index of\"",                  "Finds open directory listings exposing file structure"),
    ("⚙️  Config Files",            "site:{d} ext:xml OR ext:conf OR ext:cfg OR ext:ini OR ext:env", "Exposed configuration files"),
    ("🗃️  Database Files",          "site:{d} ext:sql OR ext:dbf OR ext:mdb OR ext:sqlite", "Exposed database dumps"),
    ("📄  Documents",               "site:{d} ext:pdf OR ext:doc OR ext:docx OR ext:xls OR ext:xlsx", "Exposed office documents"),
    ("📋  Log Files",               "site:{d} ext:log",                         "Server/application log files"),
    ("💾  Backup Files",            "site:{d} ext:bak OR ext:backup OR ext:old OR ext:orig", "Old/backup files left on server"),
    ("🔐  Login Panels",            "site:{d} inurl:login OR inurl:admin OR inurl:signin OR inurl:dashboard", "Admin/login portals"),
    ("🔑  Password Files",          "site:{d} intext:password OR intext:passwd", "Pages containing password strings"),
    ("💻  WordPress",               "site:{d} inurl:wp-admin OR inurl:wp-content OR inurl:wp-login.php", "WordPress admin/config paths"),
    ("🚫  Error Pages",             "site:{d} intitle:\"error\" OR intitle:\"exception\" OR intitle:\"stack trace\"", "Error/debug pages leaking info"),
    ("🔌  API Keys",                "site:{d} intext:\"api_key\" OR intext:\"apikey\" OR intext:\"access_token\"", "Exposed API keys in pages"),
    ("📂  Source Code",             "site:{d} ext:php OR ext:py OR ext:rb OR ext:java OR ext:js", "Exposed source code files"),
    ("☁️  Cloud Storage",           "\"{d}\" site:s3.amazonaws.com OR site:storage.googleapis.com", "Cloud storage buckets linked to domain"),
    ("🔓  Open Redirect",           "site:{d} inurl:redirect= OR inurl:url= OR inurl:goto=", "Potential open redirect parameters"),
    ("🕵️  Sensitive Info",          "site:{d} intext:\"internal use only\" OR intext:\"confidential\"", "Confidential pages indexed"),
]

def google_dorking(domain):
    console.print(f"\n[cyan]🔍 Google Dork Generator for: [bold]{domain}[/][/]")
    table = Table(title=f"Google Dorking Methods — {domain}", border_style="cyan", show_lines=True)
    table.add_column("Title", style="bold yellow", max_width=22)
    table.add_column("Description", style="dim", max_width=35)
    table.add_column("Google Search URL", style="cyan")
    report_lines = []
    for title, dork_tmpl, desc in DORKS:
        dork = dork_tmpl.replace("{d}", domain)
        encoded = dork.replace(" ", "+")
        url = f"https://www.google.com/search?q={encoded}"
        table.add_row(title, desc, url)
        report_lines.append(f"{title}\n  Dork: {dork}\n  URL:  {url}\n")
    console.print(table)
    return "\n".join(report_lines)

# ─── GITHUB SEARCH ────────────────────────────────────────────────
def github_search(domain):
    console.print(f"\n[cyan]🔍 GitHub search for: [bold]{domain}[/][/]")
    report_lines = []
    hdrs = {"User-Agent": "ReconX-OSINT-Tool", "Accept": "application/vnd.github.v3+json"}
    queries = [domain, f'"{domain}" password', f'"{domain}" api_key', f'"{domain}" secret']
    for q in queries:
        console.print(f"[dim]  Searching GitHub: {q}[/]")
        try:
            r = requests.get(f"https://api.github.com/search/repositories?q={q}&per_page=5", headers=hdrs, timeout=10)
            if r.status_code == 200:
                items = r.json().get("items", [])
                if not items: continue
                table = Table(title=f"GitHub: {q}", border_style="cyan")
                table.add_column("Repository", style="yellow")
                table.add_column("⭐", style="green", max_width=6)
                table.add_column("Description", style="white")
                table.add_column("URL", style="cyan")
                for item in items:
                    name = item.get("full_name","")
                    stars = str(item.get("stargazers_count",0))
                    desc = (item.get("description","") or "")[:60]
                    url = item.get("html_url","")
                    table.add_row(name, stars, desc, url)
                    report_lines.append(f"{name} | ⭐{stars} | {url}")
                console.print(table)
            elif r.status_code == 403:
                console.print("[yellow]GitHub rate limit reached. Try again later.[/]")
                break
        except Exception as e:
            console.print(f"[red]GitHub search error: {e}[/]")
    return "\n".join(report_lines)


# ─── ENDPOINT & PARAMETER FINDER ─────────────────────────────────
def endpoint_finder(domain):
    console.print(f"\n[cyan]🔍 Endpoint & Parameter Finder for: [bold]{domain}[/][/]")
    console.print("[dim]Auto-discovering all active subdomains then crawling each...[/]")
    resolved = get_active_subdomains(domain)
    all_hosts = list(resolved.keys()) or [domain]
    console.print(f"[green]Crawling {len(all_hosts)} host(s) for endpoints...[/]")
    hdrs = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    all_report = []

    for h in all_hosts[:15]:
        endpoints = set()
        params_with_vals = set()  # param=? style
        hidden_fields = []
        for proto in ["https", "http"]:
            try:
                r = requests.get(f"{proto}://{h}", headers=hdrs, timeout=8, verify=False)
                html = r.text
                # Extract paths
                for m in re.findall(r'["\'](/[a-zA-Z0-9_\-\./]+(?:\?[^"\'<> ]*)?)["\']', html):
                    endpoints.add(m)
                # Extract full URLs from this domain and pull params
                for m in re.findall(r'href=["\']([^"\'<>]+)["\']|src=["\']([^"\'<>]+)["\']|action=["\']([^"\'<>]+)["\']', html):
                    for link in m:
                        if not link: continue
                        parsed = urlparse(link)
                        if parsed.query:
                            for kv in parsed.query.split("&"):
                                key = kv.split("=")[0]
                                if key:
                                    params_with_vals.add(f"{parsed.path}?{key}=?")
                # Hidden inputs
                for m in re.findall(r'<input[^>]*type=["\']hidden["\'][^>]*name=["\']([^"\']+)["\'][^>]*value=["\']([^"\']*)["\']', html, re.I):
                    hidden_fields.append(f"name={m[0]} value={m[1]}")
                # JS files for extra endpoints
                js_files = re.findall(r'src=["\']([^"\']+\.js)["\']', html)
                for jsf in js_files[:5]:
                    try:
                        jsurl = jsf if jsf.startswith("http") else f"{proto}://{h}/{jsf.lstrip('/')}"
                        js_resp = requests.get(jsurl, timeout=5, verify=False, headers=hdrs)
                        for m in re.findall(r'["\`](/api/[a-zA-Z0-9_\-\./]+)["\`]', js_resp.text):
                            endpoints.add(m)
                    except: pass
                break
            except: continue

        if not endpoints and not params_with_vals and not hidden_fields:
            continue
        all_report.append(f"\n{'='*50}\nHost: {h}\n{'='*50}")
        # Endpoints table
        if endpoints:
            t = Table(title=f"Paths/Endpoints — {h}", border_style="cyan")
            t.add_column("Endpoint", style="green")
            for ep in sorted(endpoints)[:40]:
                t.add_row(ep)
                all_report.append(f"  Endpoint: {ep}")
            console.print(t)
        # Params with =? table
        if params_with_vals:
            t2 = Table(title=f"Parameters (=? format) — {h}", border_style="yellow")
            t2.add_column("URL with Parameter", style="yellow")
            for pv in sorted(params_with_vals)[:30]:
                t2.add_row(pv)
                all_report.append(f"  Param: {pv}")
            console.print(t2)
        # Hidden fields table
        if hidden_fields:
            t3 = Table(title=f"Hidden Input Fields — {h}", border_style="red")
            t3.add_column("Field", style="white")
            for hf in hidden_fields[:20]:
                t3.add_row(hf)
                all_report.append(f"  Hidden: {hf}")
            console.print(t3)
    return "\n".join(all_report) if all_report else "No endpoints found."


# ─── MAIN LOOP ────────────────────────────────────────────────────
def main():
    print_banner()
    while True:
        print_menu()
        try:
            choice = IntPrompt.ask("\n[cyan]Select an option[/]")
        except (KeyboardInterrupt, EOFError):
            console.print("\n[bold green]Stay secure! Goodbye.[/]\n")
            break

        if choice == 13:
            console.print("\n[bold green]Stay secure! Goodbye.[/]\n")
            break
        if choice == 12:
            os.system("clear")
            print_banner()
            continue
        if not (1 <= choice <= 11):
            console.print("[red]Invalid option. Please select 1-13.[/]")
            time.sleep(1)
            continue

        while True:
            domain = Prompt.ask("[cyan]Enter target domain (e.g., example.com or https://example.com/path)[/]").strip()
            domain = clean_domain(domain)
            if not domain:
                console.print("[red]Invalid input. Please try again with a valid domain name.[/]")
                continue
            
            if ' ' in domain or not '.' in domain:
                console.print("[red]Invalid domain format. Please try again (e.g., example.com).[/]")
                continue
                
            console.print(f"[dim]Target: [bold]{domain}[/][/dim]")
            if check_auth(domain):
                break
            else:
                console.print("[yellow]Authorization required. Please enter a domain you are authorized to scan.[/]")

        try:
            if choice == 1:
                subs, _ = scan_subdomains(domain)
                live, _ = scan_live_hosts(subs if subs else [domain], domain=domain)
                ports, _ = scan_ports(live if live else [domain])
                scan_tech(domain)
                scan_vulns(live if live else [domain])
                save_report(domain, "full_scan", "Full scan completed.")
            elif choice == 2:
                _, rep = scan_subdomains(domain)
                save_report(domain, "subdomains", rep)
            elif choice == 3:
                live, rep = scan_live_hosts([domain], domain=domain)
                save_report(domain, "live_hosts", rep)
            elif choice == 4:
                _, rep = scan_ports([domain])
                save_report(domain, "ports", rep)
            elif choice == 5:
                rep = scan_tech(domain)
                save_report(domain, "tech", rep)
            elif choice == 6:
                live, _ = scan_live_hosts([domain], domain=domain)
                rep = scan_vulns(live if live else [domain])
                save_report(domain, "vulns", rep)
            elif choice == 7:
                rep = scan_dns(domain)
                save_report(domain, "dns", rep)
            elif choice == 8:
                rep = scan_whois(domain)
                save_report(domain, "whois", rep)
            elif choice == 9:
                rep = google_dorking(domain)
                save_report(domain, "google_dorks", rep)
            elif choice == 10:
                rep = github_search(domain)
                save_report(domain, "github", rep)
            elif choice == 11:
                rep = endpoint_finder(domain)
                save_report(domain, "endpoints", rep)
        except KeyboardInterrupt:
            console.print("\n[yellow]Scan interrupted.[/]")

        console.print("\n[dim]Press [bold]Enter[/] to return to menu or [bold]Ctrl+C[/] to exit.[/]")
        try:
            input()
        except (KeyboardInterrupt, EOFError):
            console.print("\n[bold green]Stay secure! Goodbye.[/]\n")
            break

if __name__ == "__main__":
    main()
