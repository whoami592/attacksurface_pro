#!/usr/bin/env python3
"""AttackSurface Intelligence Pro - external attack surface inventory and monitoring.
Coded by Cyber OTC.  For domains you own or have written permission to assess.
Requires: Python 3.9+ and dnspython  (pip install dnspython)
"""
import argparse, concurrent.futures as cf, csv, datetime as dt, html, http.client, ipaddress
import json, re, secrets, socket, sqlite3, ssl, sys, time, urllib.parse, urllib.request
from pathlib import Path

try:
    import dns.exception, dns.resolver
except ImportError:
    sys.exit("Missing dependency. Run:  pip install dnspython")

BANNER = r"""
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
"""

COMMON_SUBS = ("www mail webmail smtp imap pop ftp vpn remote portal api dev test staging uat "
               "beta demo admin cpanel ns1 ns2 m mobile app apps blog shop store support help "
               "docs git gitlab jenkins ci db mysql backup old new cdn static assets img files "
               "secure login sso auth intranet extranet owa autodiscover status monitor").split()

# port: (service, risk points, severity)
PORTS = {
    21: ("FTP", 15, "MEDIUM"), 22: ("SSH", 5, "LOW"), 23: ("Telnet", 30, "HIGH"),
    25: ("SMTP", 2, "INFO"), 53: ("DNS", 2, "INFO"), 80: ("HTTP", 0, "INFO"),
    110: ("POP3", 8, "LOW"), 143: ("IMAP", 8, "LOW"), 443: ("HTTPS", 0, "INFO"),
    445: ("SMB", 40, "CRITICAL"), 1433: ("MSSQL", 35, "HIGH"), 1521: ("Oracle", 35, "HIGH"),
    2375: ("Docker API", 45, "CRITICAL"), 3306: ("MySQL", 30, "HIGH"), 3389: ("RDP", 35, "HIGH"),
    5432: ("PostgreSQL", 30, "HIGH"), 5900: ("VNC", 35, "HIGH"), 6379: ("Redis", 40, "CRITICAL"),
    8080: ("HTTP-alt", 5, "LOW"), 8443: ("HTTPS-alt", 3, "INFO"),
    9200: ("Elasticsearch", 40, "CRITICAL"), 27017: ("MongoDB", 40, "CRITICAL"),
}
SEC_HEADERS = {"strict-transport-security": 6, "content-security-policy": 5,
               "x-content-type-options": 2, "x-frame-options": 3}
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$")


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def finding(severity, points, title, detail=""):
    return {"severity": severity, "points": points, "title": title, "detail": detail}


def in_scope(name, domain):
    name = name.lower().rstrip(".")
    return (name == domain or name.endswith("." + domain)) and bool(DOMAIN_RE.match(name))


# ---------------------------------------------------------------- DNS intelligence
def resolver(timeout=4.0):
    r = dns.resolver.Resolver()
    r.timeout, r.lifetime = timeout, timeout
    return r


def query(name, rtype):
    """Return (records, status). status: ok | nodata | nxdomain | error"""
    try:
        return sorted(a.to_text().rstrip(".") for a in resolver().resolve(name, rtype)), "ok"
    except dns.resolver.NXDOMAIN:
        return [], "nxdomain"
    except dns.resolver.NoAnswer:
        return [], "nodata"
    except (dns.exception.DNSException, OSError):
        return [], "error"


def domain_intel(domain):
    records = {t: query(domain, t)[0] for t in ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA")}
    findings = []
    txt = [t.replace('" "', "").strip('"') for t in records["TXT"]]
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    dmarc_raw, dmarc_status = query("_dmarc." + domain, "TXT")
    dmarc = [t.replace('" "', "").strip('"') for t in dmarc_raw if "v=dmarc1" in t.lower()]
    records["DMARC"] = dmarc
    if query(domain, "TXT")[1] != "error":
        if not spf:
            findings.append(finding("MEDIUM", 12, "No SPF record", "Email spoofing is easier"))
        elif any("+all" in s for s in spf):
            findings.append(finding("HIGH", 25, "SPF allows any sender (+all)", spf[0]))
    if dmarc_status != "error":
        if not dmarc:
            findings.append(finding("MEDIUM", 12, "No DMARC record", "Add _dmarc TXT record"))
        elif re.search(r"\bp\s*=\s*none\b", dmarc[0], re.I):
            findings.append(finding("LOW", 5, "DMARC policy is p=none", "Monitoring only"))
    if not records["CAA"] and query(domain, "CAA")[1] != "error":
        findings.append(finding("LOW", 3, "No CAA record", "Any CA may issue certificates"))
    return records, findings


# ---------------------------------------------------------------- Asset discovery
def from_ct_logs(domain):
    url = "https://crt.sh/?q=" + urllib.parse.quote("%." + domain) + "&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "AttackSurfacePro/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            rows = json.load(resp)
    except Exception as exc:
        print(f"  [!] Certificate log lookup failed ({exc}); using other sources")
        return set()
    names = set()
    for row in rows:
        for n in str(row.get("name_value", "")).lower().split("\n"):
            n = n.strip().removeprefix("*.")
            if in_scope(n, domain):
                names.add(n)
    return names


def wildcard_ips(domain):
    ips = set()
    for _ in range(2):
        ips.update(query(f"{secrets.token_hex(8)}.{domain}", "A")[0])
    return ips


def resolve_host(host):
    a, s1 = query(host, "A")
    aaaa, s2 = query(host, "AAAA")
    cname, _ = query(host, "CNAME")
    ips = a + aaaa
    status = "live" if ips else "error" if "error" in (s1, s2) else "unresolved"
    return {"host": host, "ips": ips, "cname": cname[0] if cname else "", "status": status}


# ---------------------------------------------------------------- Exposure monitoring
def port_open(ip, port, timeout):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def tls_check(host, ip, port=443):
    findings, info = [], {}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=6) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                cert = s.getpeercert()
                info = {"version": s.version(), "expires": cert.get("notAfter", "")}
        days = int((ssl.cert_time_to_seconds(info["expires"]) - time.time()) // 86400)
        info["days_left"] = days
        if days < 14:
            findings.append(finding("HIGH", 20, f"TLS certificate expires in {days} days", info["expires"]))
        elif days < 30:
            findings.append(finding("MEDIUM", 8, f"TLS certificate expires in {days} days", info["expires"]))
        if info["version"] in ("TLSv1", "TLSv1.1"):
            findings.append(finding("MEDIUM", 12, "Outdated TLS version", info["version"]))
    except ssl.SSLCertVerificationError as exc:
        findings.append(finding("HIGH", 25, "Invalid TLS certificate", exc.verify_message))
    except (OSError, ssl.SSLError) as exc:
        findings.append(finding("INFO", 0, "TLS handshake failed", str(exc)[:120]))
    return info, findings


def http_check(host, ip, port, use_tls):
    """One HEAD request to the verified IP. Redirects are recorded, never followed."""
    try:
        raw = socket.create_connection((ip, port), timeout=6)
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # validity: tls_check
            raw = ctx.wrap_socket(raw, server_hostname=host)
        conn = http.client.HTTPConnection(host, port, timeout=6)
        conn.sock = raw
        conn.request("HEAD", "/", headers={"Host": host, "User-Agent": "AttackSurfacePro/1.0"})
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return {"port": port, "status": resp.status, "server": headers.get("server", ""),
                "location": headers.get("location", ""), "headers": headers}
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError):
        return None


def assess(asset, ports, timeout, allow_private):
    findings, asset["ports"], asset["web"], asset["tls"] = [], [], [], {}
    host, cname = asset["host"], asset["cname"]
    if cname and not asset["ips"] and query(cname, "A")[1] == "nxdomain":
        findings.append(finding("HIGH", 35, "Dangling CNAME (possible subdomain takeover)", cname))
    public = [i for i in asset["ips"] if ipaddress.ip_address(i).is_global]
    if len(public) < len(asset["ips"]):
        findings.append(finding("LOW", 5, "Public DNS reveals an internal/reserved IP",
                                ", ".join(sorted(set(asset["ips"]) - set(public)))))
    targets = asset["ips"] if allow_private else public
    if targets:
        ip = targets[0]  # IPv4 first; one address per host keeps the load low
        with cf.ThreadPoolExecutor(max_workers=10) as pool:
            hits = list(pool.map(lambda p: (p, port_open(ip, p, timeout)), ports))
        asset["ports"] = [p for p, ok in hits if ok]
        for p in asset["ports"]:
            name, pts, sev = PORTS.get(p, ("unknown", 5, "LOW"))
            if pts:
                findings.append(finding(sev, pts, f"Exposed service: {name} ({p})", ip))
        if 443 in asset["ports"]:
            asset["tls"], f = tls_check(host, ip)
            findings += f
        for p, use_tls in ((80, False), (443, True), (8080, False), (8443, True)):
            if p not in asset["ports"]:
                continue
            web = http_check(host, ip, p, use_tls)
            if not web:
                continue
            headers = web.pop("headers")
            asset["web"].append(web)
            if re.search(r"\d+\.\d+", web["server"]):
                findings.append(finding("LOW", 4, "Server version disclosed", web["server"]))
            if p == 443 and web["status"] < 500:
                for h, pts in SEC_HEADERS.items():
                    if h not in headers:
                        findings.append(finding("LOW", pts, f"Missing header: {h}"))
            if p == 80 and web["status"] < 400 and not web["location"].startswith("https://"):
                findings.append(finding("MEDIUM", 10, "HTTP does not redirect to HTTPS"))
    asset["findings"] = findings
    return asset


# ---------------------------------------------------------------- Risk scoring
def risk(findings):
    """0-100. Worst finding counts fully, the rest at 40%, so noise cannot outrank a real exposure."""
    pts = sorted((f["points"] for f in findings), reverse=True)
    score = min(100, round((pts[0] + 0.4 * sum(pts[1:])) if pts else 0))
    floor = {"CRITICAL": 75, "HIGH": 50}
    score = max([score] + [floor.get(f["severity"], 0) for f in findings])
    level = ("CRITICAL" if score >= 75 else "HIGH" if score >= 50 else
             "MEDIUM" if score >= 25 else "LOW" if score > 0 else "NONE")
    return score, level


# ---------------------------------------------------------------- Inventory + monitoring
def open_db(path):
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, domain TEXT, at TEXT, data TEXT)")
    return db


def history(db, domain, limit=2):
    rows = db.execute("SELECT data FROM scans WHERE domain=? ORDER BY id DESC LIMIT ?",
                      (domain, limit)).fetchall()
    return [json.loads(r[0]) for r in rows]


def diff(old, new):
    changes = []
    if not old:
        return changes
    a = {x["host"]: x for x in old["assets"]}
    for x in new["assets"]:
        prev = a.get(x["host"])
        if x["status"] == "error":
            continue
        if prev is None:
            changes.append(f"NEW asset: {x['host']}")
            continue
        for p in sorted(set(x["ports"]) - set(prev["ports"])):
            changes.append(f"NEW open port: {x['host']}:{p}")
        for p in sorted(set(prev["ports"]) - set(x["ports"])):
            changes.append(f"Port closed: {x['host']}:{p}")
        if prev["status"] == "live" and x["status"] == "unresolved":
            changes.append(f"Asset stopped resolving: {x['host']}")
        elif prev["ips"] and x["ips"] and set(prev["ips"]) != set(x["ips"]):
            changes.append(f"IP changed: {x['host']} {prev['ips']} -> {x['ips']}")
        for t in sorted({f["title"] for f in x["findings"]} - {f["title"] for f in prev["findings"]}):
            changes.append(f"NEW finding: {x['host']} - {t}")
    return changes


# ---------------------------------------------------------------- Reports
def csv_safe(value):
    s = str(value)
    return "'" + s if s.startswith(("=", "+", "-", "@", "\t", "\r")) else s


def write_reports(result, outdir):
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    stem = out / f"{result['domain']}_{result['at'].replace(':', '').replace('+0000', '')}"
    Path(f"{stem}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    with open(f"{stem}.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["host", "status", "ips", "cname", "open_ports", "score", "level", "findings"])
        for x in result["assets"]:
            w.writerow(map(csv_safe, [x["host"], x["status"], " ".join(x["ips"]), x["cname"],
                       " ".join(map(str, x["ports"])), x["score"], x["level"],
                       "; ".join(f["title"] for f in x["findings"])]))
    e = lambda v: html.escape(str(v))
    color = {"CRITICAL": "#ff4d4d", "HIGH": "#ff9f43", "MEDIUM": "#ffd32a", "LOW": "#7bed9f", "NONE": "#888"}
    rows = "".join(
        f"<tr><td>{e(x['host'])}<br><small>{e(x['cname'])}</small></td><td>{e(x['status'])}</td>"
        f"<td>{e(', '.join(x['ips']))}</td><td>{e(', '.join(map(str, x['ports'])))}</td>"
        f"<td style='color:{color[x['level']]}'><b>{x['score']}</b> {x['level']}</td><td>"
        + "<br>".join(f"[{e(f['severity'])}] {e(f['title'])} <small>{e(f['detail'])}</small>"
                      for f in x["findings"]) + "</td></tr>" for x in result["assets"])
    dns_rows = "".join(f"<tr><td>{e(k)}</td><td>{'<br>'.join(map(e, v)) or '-'}</td></tr>"
                       for k, v in result["dns"].items())
    changes = "".join(f"<li>{e(c)}</li>" for c in result["changes"]) or "<li>No changes / first scan</li>"
    Path(f"{stem}.html").write_text(f"""<!doctype html><meta charset="utf-8">
<title>ASI Pro - {e(result['domain'])}</title><style>
body{{background:#050805;color:#cfe;font-family:Consolas,monospace;margin:24px}}
h1,h2{{color:#3f6}}table{{border-collapse:collapse;width:100%;margin-bottom:24px}}
td,th{{border:1px solid #164;padding:6px 8px;text-align:left;vertical-align:top;word-break:break-word}}
th{{background:#0d1f12}}small{{color:#8a9}}pre{{color:#3f6;line-height:1.1}}</style>
<pre>{e(BANNER)}</pre><h1>{e(result['domain'])}: {result['score']}/100 {result['level']}</h1>
<p>Scan time (UTC): {e(result['at'])} | Assets: {len(result['assets'])}</p>
<h2>Changes since last scan</h2><ul>{changes}</ul>
<h2>Asset inventory</h2><table><tr><th>Host</th><th>Status</th><th>IPs</th><th>Ports</th><th>Risk</th>
<th>Findings</th></tr>{rows}</table><h2>DNS intelligence</h2><table>{dns_rows}</table>
""", encoding="utf-8")
    return stem


# ---------------------------------------------------------------- Orchestration
def scan(domain, args, db):
    print(f"\n[*] Target: {domain}\n[1/5] DNS intelligence")
    records, dom_findings = domain_intel(domain)

    print("[2/5] Asset discovery")
    previous = history(db, domain, 1)
    known = {x["host"] for x in previous[0]["assets"]} if previous else set()
    names = {domain} | known | {f"{s}.{domain}" for s in COMMON_SUBS}
    if not args.no_ct:
        names |= from_ct_logs(domain)
    if args.hosts_file:
        for line in Path(args.hosts_file).read_text(encoding="utf-8").splitlines():
            n = line.strip().lower().rstrip(".")
            if in_scope(n, domain):
                names.add(n)
            elif n:
                print(f"  [!] Skipped out-of-scope or invalid: {n}")
    wild = wildcard_ips(domain)
    with cf.ThreadPoolExecutor(max_workers=args.workers) as pool:
        resolved = list(pool.map(resolve_host, sorted(names)))
    guessed = {f"{s}.{domain}" for s in COMMON_SUBS}
    assets = []
    for x in resolved:
        is_wild = bool(wild) and x["ips"] and set(x["ips"]) <= wild and x["host"] in guessed
        keep = x["status"] == "live" or x["cname"] or x["host"] in known or x["host"] == domain
        if keep and not (is_wild and x["host"] not in known):
            assets.append(x)
    print(f"  [+] {len(assets)} assets" + (" (wildcard DNS detected)" if wild else ""))

    print("[3/5] Exposure monitoring")
    with cf.ThreadPoolExecutor(max_workers=max(1, args.workers // 4)) as pool:
        assets = list(pool.map(lambda x: assess(x, args.ports, args.timeout, args.allow_private), assets))

    print("[4/5] Risk scoring")
    for x in assets:
        if x["host"] == domain:
            x["findings"] += dom_findings
        x["score"], x["level"] = risk(x["findings"])
    assets.sort(key=lambda x: (-x["score"], x["host"]))
    top = assets[0]["score"] if assets else 0
    result = {"domain": domain, "at": now(), "dns": records, "assets": assets, "score": top,
              "level": next((a["level"] for a in assets), "NONE")}
    result["changes"] = diff(previous[0] if previous else None, result)

    print("[5/5] Saving inventory and reports")
    with db:
        db.execute("INSERT INTO scans(domain, at, data) VALUES(?,?,?)",
                   (domain, result["at"], json.dumps(result)))
    stem = write_reports(result, args.out)

    print(f"\n{'HOST':<40}{'SCORE':<7}{'LEVEL':<10}PORTS")
    for x in assets:
        print(f"{x['host'][:39]:<40}{x['score']:<7}{x['level']:<10}{','.join(map(str, x['ports']))}")
    for c in result["changes"]:
        print("  [CHANGE] " + c)
    print(f"\nOverall risk: {result['score']}/100 {result['level']}\nReports: {stem}.html / .json / .csv")


def parse_ports(text):
    ports = sorted({int(p) for p in text.split(",")})
    if not all(0 < p < 65536 for p in ports):
        raise argparse.ArgumentTypeError("ports must be 1-65535")
    return ports


def main():
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")  # Windows console + banner
    print(BANNER)
    ap = argparse.ArgumentParser(description="External attack surface intelligence")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="discover and assess a domain")
    s.add_argument("domain")
    s.add_argument("--authorized", action="store_true", help="you own it or have written permission")
    s.add_argument("--hosts-file", help="extra hostnames, one per line")
    s.add_argument("--ports", type=parse_ports, default=sorted(PORTS), help="e.g. 22,80,443")
    s.add_argument("--workers", type=int, choices=range(1, 51), default=20, metavar="1-50")
    s.add_argument("--timeout", type=float, default=1.5)
    s.add_argument("--no-ct", action="store_true", help="skip certificate transparency lookup")
    s.add_argument("--allow-private", action="store_true", help="also probe internal IPs you own")
    s.add_argument("--watch", type=float, metavar="HOURS", help="rescan every N hours (min 1)")
    s.add_argument("--out", default="reports")
    for name in ("assets", "changes"):
        sub.add_parser(name, help=f"show saved {name}").add_argument("domain")
    ap.add_argument("--db", default="attacksurface.db")
    args = ap.parse_args()

    domain = args.domain.strip().lower().rstrip(".")
    if not DOMAIN_RE.match(domain):
        sys.exit("Invalid domain. Example: example.com (no http:// and no path)")
    db = open_db(args.db)

    if args.cmd != "scan":
        saved = history(db, domain, 1)
        if not saved:
            sys.exit("No scans saved for this domain yet.")
        if args.cmd == "assets":
            for x in saved[0]["assets"]:
                print(f"{x['host']:<40}{x['status']:<12}{x['score']:<5}{x['level']}")
        else:
            print("\n".join(saved[0]["changes"]) or "No changes in the latest scan.")
        return

    if not args.authorized:
        print(f"This actively connects to hosts under {domain}.")
        if input("Do you own it or have written permission? Type YES: ").strip() != "YES":
            sys.exit("Stopped: authorization not confirmed.")
    while True:
        scan(domain, args, db)
        if not args.watch:
            break
        hours = max(1.0, args.watch)
        print(f"Next scan in {hours:g} h (Ctrl+C to stop)")
        time.sleep(hours * 3600)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nStopped.")
