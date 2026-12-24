#!/usr/bin/env python3
"""
Shodan Recon - passive attack-surface discovery via the Shodan API.

Developer : Rishu Rana
GitHub    : https://github.com/Rishurana2867
X         : https://x.com/Rishurana2867
LinkedIn  : https://linkedin.com/in/rishurana2867

Use ONLY against assets you own or that are explicitly in scope of a
bug bounty program / written authorization.
"""

import argparse
import csv
import datetime as dt
import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

try:
    import requests
except ImportError:
    sys.exit("[!] Missing dependency. Run: pip install -r requirements.txt")

__version__ = "1.0.0"
API = "https://api.shodan.io"

# --------------------------------------------------------------------------
# Query library.  {t} is replaced with the target domain.
# --------------------------------------------------------------------------


def _titles(*titles):
    return [f'hostname:{{t}} http.title:"{x}"' for x in titles]


def _words(*words):
    return [f'hostname:{{t}} "{x}"' for x in words]


def _ports(*ports):
    return [f"hostname:{{t}} port:{p}" for p in ports]


QUERIES = {
    "base": [
        "hostname:{t}",
        'ssl:"{t}"',
        "ssl.cert.subject.cn:{t}",
    ],
    "admin_panels": _titles(
        "Admin", "Admin Panel", "Administration", "Dashboard", "Control Panel",
        "Login", "Sign in", "Management", "User Portal", "SSO", "Identity Provider",
        "phpMyAdmin", "cPanel", "Webmin",
    ),
    "environments": _titles(
        "Staging", "Development", "Testing", "Sandbox", "QA", "UAT",
        "Preproduction", "Test Environment", "Dev",
    ),
    "devops_monitoring": _titles(
        "Grafana", "Kibana", "Prometheus", "Jenkins", "SonarQube",
        "RabbitMQ Management", "Consul", "Portainer", "GitLab", "Gitea",
        "Kubernetes Dashboard", "Argo CD", "Harbor", "Nexus Repository",
        "Zabbix", "Nagios",
    ),
    "api_docs": _titles(
        "Swagger UI", "API Documentation", "OpenAPI", "Redoc", "GraphQL",
        "API Explorer", "GraphiQL", "Postman",
    ),
    "debug_errors": _words(
        "debug", "stack trace", "traceback", "exception", "internal server error",
        "development mode", "debug mode", "configuration", "environment variables",
        "application error", "database error", "Whoops", "phpinfo()",
        "Fatal error", "SQL syntax",
    ),
    "directory_listing": [
        'hostname:{t} http.title:"Index of"',
        'hostname:{t} "Directory listing"',
        'hostname:{t} "Parent Directory"',
        'hostname:{t} "Index of /backup"',
        'hostname:{t} "Index of /uploads"',
        'hostname:{t} "Index of /.git"',
    ],
    "sensitive_files": [
        'hostname:{t} http.html:"DB_PASSWORD"',
        'hostname:{t} http.html:"AWS_SECRET_ACCESS_KEY"',
        'hostname:{t} http.html:"BEGIN RSA PRIVATE KEY"',
        'hostname:{t} http.title:"phpinfo()"',
        'hostname:{t} http.html:"[core]" http.html:"repositoryformatversion"',
        'hostname:{t} http.title:"Apache Status"',
        'hostname:{t} http.title:"Server Status"',
    ],
    "databases_cache": _ports(3306, 5432, 27017, 6379, 9200, 9300, 11211, 1433, 5984, 2375, 6443),
    "remote_services": _ports(22, 21, 23, 25, 3389, 5900),
    "alt_web_ports": _ports(8080, 8443, 8000, 8888, 9000),
    "tech_stack": [
        "hostname:{t} product:nginx",
        "hostname:{t} product:Apache",
        "hostname:{t} product:OpenSSH",
        "hostname:{t} product:WordPress",
        "hostname:{t} product:PHP",
        "hostname:{t} product:MySQL",
        "hostname:{t} product:PostgreSQL",
        "hostname:{t} product:Microsoft-IIS",
        "hostname:{t} product:Tomcat",
        "hostname:{t} product:Elasticsearch",
    ],
    "ssl_tls": [
        "hostname:{t} has_ssl:true",
        "hostname:{t} ssl.cert.expired:true",
        "hostname:{t} ssl.version:sslv3",
        "hostname:{t} ssl.version:tlsv1",
        "hostname:{t} ssl.cert.fingerprint:*",
    ],
    "vulns": [
        "hostname:{t} has_vuln:true",
        "hostname:{t} vuln:CVE-2021-44228",
        "hostname:{t} vuln:CVE-2021-41773",
        "hostname:{t} vuln:CVE-2023-23397",
        "hostname:{t} vuln:CVE-2022-22965",
    ],
    "cloud_storage": [
        'hostname:{t} "amazonaws.com"',
        'hostname:{t} "cloudfront.net"',
        'hostname:{t} "storage.googleapis.com"',
        'hostname:{t} "blob.core.windows.net"',
        'hostname:{t} "firebaseio.com"',
        'hostname:{t} "digitaloceanspaces.com"',
    ],
    "http_status": [
        "hostname:{t} has_screenshot:true",
        "hostname:{t} http.status:200",
        "hostname:{t} http.status:401",
        "hostname:{t} http.status:403",
        "hostname:{t} http.status:500",
    ],
}

# --------------------------------------------------------------------------
# Terminal helpers
# --------------------------------------------------------------------------


class C:
    on = True
    R, G, Y, B, M, CY, DIM, BOLD, END = (
        "\033[91m", "\033[92m", "\033[93m", "\033[94m", "\033[95m",
        "\033[96m", "\033[2m", "\033[1m", "\033[0m",
    )

    @classmethod
    def c(cls, color, text):
        return f"{color}{text}{cls.END}" if cls.on else str(text)


BANNER = r"""
   _____ __              __                ____
  / ___// /_  ____  ____/ /___ _____      / __ \___  _________  ____
  \__ \/ __ \/ __ \/ __  / __ `/ __ \    / /_/ / _ \/ ___/ __ \/ __ \
 ___/ / / / / /_/ / /_/ / /_/ / / / /   / _, _/  __/ /__/ /_/ / / / /
/____/_/ /_/\____/\__,_/\__,_/_/ /_/   /_/ |_|\___/\___/\____/_/ /_/
"""


def print_banner(show_logo=True):
    if show_logo:
        print(C.c(C.CY, BANNER))
    print(C.c(C.BOLD, f"  Shodan Recon v{__version__}") + "  - passive attack surface discovery")
    print(f"  Developer : {C.c(C.G, 'Rishu Rana')}")
    print(f"  GitHub    : github.com/Rishurana2867")
    print(f"  X         : x.com/Rishurana2867  (@Rishurana2867)")
    print(f"  LinkedIn  : linkedin.com/in/rishurana2867")
    print(C.c(C.Y, "  Only scan targets you own or are authorized to test.\n"))


# --------------------------------------------------------------------------
# Shodan client
# --------------------------------------------------------------------------


class ShodanError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


class Shodan:
    def __init__(self, key, delay=1.1, timeout=30):
        self.key = key
        self.delay = delay
        self.timeout = timeout
        self.s = requests.Session()
        self.s.headers["User-Agent"] = f"shodan-recon/{__version__}"
        self._last = 0.0

    def _get(self, path, params=None, retries=3):
        params = dict(params or {})
        params["key"] = self.key
        for attempt in range(retries):
            wait = self.delay - (time.time() - self._last)
            if wait > 0:
                time.sleep(wait)
            try:
                r = self.s.get(f"{API}{path}", params=params, timeout=self.timeout)
            except requests.RequestException as e:
                if attempt == retries - 1:
                    raise ShodanError(0, f"network error: {e}")
                time.sleep(2 * (attempt + 1))
                continue
            finally:
                self._last = time.time()

            if r.status_code == 200:
                return r.json()
            if r.status_code == 429:
                time.sleep(2 * (attempt + 1))
                continue
            try:
                msg = r.json().get("error", r.text)
            except ValueError:
                msg = r.text[:200]
            raise ShodanError(r.status_code, msg)
        raise ShodanError(429, "rate limited too many times")

    def api_info(self):
        return self._get("/api-info")

    def count(self, query):
        return self._get("/shodan/host/count", {"query": query}).get("total", 0)

    def search(self, query, page=1):
        return self._get("/shodan/host/search", {"query": query, "page": page, "minify": "false"})

    def dns_domain(self, domain):
        return self._get(f"/dns/domain/{domain}")


# --------------------------------------------------------------------------
# Logic
# --------------------------------------------------------------------------


def clean_target(raw):
    raw = raw.strip().lower()
    if "://" not in raw:
        raw = "//" + raw
    host = urlparse(raw).hostname or ""
    return host.strip(".")


def slim(m):
    http = m.get("http") or {}
    ssl_ = m.get("ssl") or {}
    cn = ""
    try:
        cn = ssl_["cert"]["subject"].get("CN", "")
    except (KeyError, TypeError):
        pass
    return {
        "ip": m.get("ip_str"),
        "port": m.get("port"),
        "transport": m.get("transport"),
        "hostnames": m.get("hostnames", []),
        "domains": m.get("domains", []),
        "org": m.get("org"),
        "isp": m.get("isp"),
        "country": (m.get("location") or {}).get("country_name"),
        "product": m.get("product"),
        "version": m.get("version"),
        "http_title": http.get("title"),
        "http_status": http.get("status"),
        "ssl_cn": cn,
        "vulns": sorted((m.get("vulns") or {}).keys()) if isinstance(m.get("vulns"), dict) else m.get("vulns", []),
        "banner": (m.get("data") or "")[:200].replace("\n", " ").strip(),
        "timestamp": m.get("timestamp"),
        "shodan_url": f"https://www.shodan.io/host/{m.get('ip_str')}",
    }


def build_queries(target, categories, custom_file, favicon_hash):
    out = []  # (category, query)
    for cat in categories:
        for q in QUERIES[cat]:
            out.append((cat, q.replace("{t}", target)))
    if favicon_hash:
        out.append(("favicon", f"hostname:{target} http.favicon.hash:{favicon_hash}"))
    if custom_file:
        for line in Path(custom_file).read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                out.append(("custom", line.replace("{t}", target)))
    # de-duplicate, keep order
    seen, uniq = set(), []
    for cat, q in out:
        if q not in seen:
            seen.add(q)
            uniq.append((cat, q))
    return uniq


def write_outputs(outdir, target, fmts, results, hosts, subdomains, meta):
    outdir.mkdir(parents=True, exist_ok=True)
    written = []

    if "json" in fmts:
        p = outdir / "results.json"
        p.write_text(json.dumps(
            {"meta": meta, "queries": results,
             "hosts": [{**h, "categories": sorted(h["categories"])} for h in hosts.values()],
             "subdomains": subdomains},
            indent=2))
        written.append(p)

    if "csv" in fmts:
        p = outdir / "hosts.csv"
        cols = ["ip", "port", "hostnames", "org", "product", "http_title", "http_status",
                "ssl_cn", "vulns", "country", "categories", "shodan_url"]
        with p.open("w", newline="") as f:
            w = csv.writer(f)
            w.writerow(cols)
            for h in hosts.values():
                w.writerow([
                    h["ip"], h["port"], ";".join(h["hostnames"]), h["org"], h["product"],
                    h["http_title"], h["http_status"], h["ssl_cn"], ";".join(h["vulns"]),
                    h["country"], ";".join(sorted(h["categories"])), h["shodan_url"],
                ])
        written.append(p)

    if "md" in fmts:
        p = outdir / "report.md"
        L = [f"# Shodan Recon report - {target}", "",
             f"- Generated: {meta['generated']}",
             f"- Queries run: {meta['queries_run']}  |  with hits: {meta['queries_with_hits']}",
             f"- Unique host:port results fetched: {len(hosts)}",
             f"- Tool: Shodan Recon v{__version__} by Rishu Rana", ""]
        if subdomains:
            L += ["## Subdomains (Shodan DNS)", ""] + [f"- `{s}`" for s in subdomains] + [""]
        L += ["## Query summary", "", "| Category | Query | Results |", "|---|---|---|"]
        for r in results:
            val = r["total"] if r["error"] is None else f"error: {r['error']}"
            L.append(f"| {r['category']} | `{r['query']}` | {val} |")
        if hosts:
            L += ["", "## Hosts", "",
                  "| IP:Port | Hostnames | Product | Title | Vulns | Categories |", "|---|---|---|---|---|---|"]
            for h in hosts.values():
                L.append(
                    f"| [{h['ip']}:{h['port']}]({h['shodan_url']}) | {', '.join(h['hostnames'])} | "
                    f"{h['product'] or ''} | {h['http_title'] or ''} | {', '.join(h['vulns'])} | "
                    f"{', '.join(sorted(h['categories']))} |")
        p.write_text("\n".join(L) + "\n")
        written.append(p)

    return written


def main():
    ap = argparse.ArgumentParser(
        prog="shodan-recon",
        description="Shodan Recon - run a curated set of Shodan dorks against a domain.",
        epilog="Developer: Rishu Rana | github.com/Rishurana2867 | x.com/Rishurana2867 | linkedin.com/in/rishurana2867",
    )
    ap.add_argument("target", nargs="?", help="target domain, e.g. example.com (prompted if omitted)")
    ap.add_argument("-k", "--key", help="Shodan API key (or set SHODAN_API_KEY)")
    ap.add_argument("-c", "--categories", help="comma-separated categories (default: all). See --list-categories")
    ap.add_argument("--list-categories", action="store_true", help="list query categories and exit")
    ap.add_argument("--fetch", action="store_true",
                    help="also download matching hosts (costs 1 query credit per page; default is count-only)")
    ap.add_argument("--max-pages", type=int, default=1, help="pages (100 results each) to fetch per query with --fetch")
    ap.add_argument("--dns", action="store_true", help="also pull known subdomains from Shodan DNS")
    ap.add_argument("--favicon-hash", help="add a favicon hash query (mmh3 hash of target favicon)")
    ap.add_argument("--custom-queries", help="file of extra queries, one per line, use {t} for the target")
    ap.add_argument("-o", "--output", default="shodan_recon_output", help="output directory")
    ap.add_argument("--format", default="json,csv,md", help="output formats: json,csv,md")
    ap.add_argument("--delay", type=float, default=1.1, help="seconds between API calls (Shodan limit: 1/s)")
    ap.add_argument("--no-color", action="store_true", help="disable colored output")
    ap.add_argument("--no-banner", action="store_true", help="hide the ASCII-art logo (screen-reader friendly)")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args()

    C.on = sys.stdout.isatty() and not args.no_color and "NO_COLOR" not in os.environ
    print_banner(show_logo=not args.no_banner)

    if args.list_categories:
        for cat, qs in QUERIES.items():
            print(f"  {C.c(C.G, cat):<30} {len(qs)} queries")
        return

    key = args.key or os.environ.get("SHODAN_API_KEY")
    if not key:
        sys.exit(C.c(C.R, "[!] No API key. Use -k KEY or export SHODAN_API_KEY=..."))

    raw = args.target or input(C.c(C.B, "[?] Enter target domain (e.g. example.com): "))
    target = clean_target(raw)
    if not target or "." not in target:
        sys.exit(C.c(C.R, "[!] Invalid domain."))

    if args.categories:
        cats = [c.strip() for c in args.categories.split(",") if c.strip()]
        bad = [c for c in cats if c not in QUERIES]
        if bad:
            sys.exit(C.c(C.R, f"[!] Unknown categories: {', '.join(bad)} (see --list-categories)"))
    else:
        cats = list(QUERIES)

    fmts = {f.strip() for f in args.format.split(",")}
    queries = build_queries(target, cats, args.custom_queries, args.favicon_hash)

    client = Shodan(key, delay=args.delay)
    try:
        info = client.api_info()
        print(f"[*] Plan: {info.get('plan')} | query credits: {info.get('query_credits')} "
              f"| scan credits: {info.get('scan_credits')}")
    except ShodanError as e:
        sys.exit(C.c(C.R, f"[!] API key check failed ({e.status}): {e.message}"))

    print(f"[*] Target: {C.c(C.BOLD, target)} | {len(queries)} queries | mode: "
          f"{'count + fetch' if args.fetch else 'count only (no credits used)'}\n")

    subdomains = []
    if args.dns:
        try:
            subdomains = sorted(client.dns_domain(target).get("subdomains", []))
            print(f"[+] Shodan DNS: {len(subdomains)} subdomains\n")
        except ShodanError as e:
            print(C.c(C.Y, f"[!] DNS lookup skipped ({e.status}): {e.message}\n"))

    results, hosts = [], {}
    try:
        for i, (cat, q) in enumerate(queries, 1):
            row = {"category": cat, "query": q, "total": 0, "error": None}
            try:
                row["total"] = client.count(q)
                if args.fetch and row["total"] > 0:
                    got = 0
                    for page in range(1, args.max_pages + 1):
                        data = client.search(q, page)
                        matches = data.get("matches", [])
                        if not matches:
                            break
                        for m in matches:
                            h = slim(m)
                            k = f"{h['ip']}:{h['port']}"
                            if k in hosts:
                                hosts[k]["categories"].add(cat)
                            else:
                                h["categories"] = {cat}
                                hosts[k] = h
                        got += len(matches)
                        if got >= row["total"]:
                            break
            except ShodanError as e:
                if e.status == 401:
                    sys.exit(C.c(C.R, "[!] Invalid API key."))
                row["error"] = f"{e.status} {e.message}"

            tag = f"[{i}/{len(queries)}]"
            if row["error"]:
                print(f"{C.c(C.DIM, tag)} {C.c(C.Y, 'SKIP')}  {q}  {C.c(C.DIM, row['error'])}")
            elif row["total"]:
                cnt = f"{row['total']:>6}"
                print(f"{C.c(C.DIM, tag)} {C.c(C.G, cnt)}  {q}")
            else:
                print(f"{C.c(C.DIM, tag)} {C.c(C.DIM, '     0')}  {C.c(C.DIM, q)}")
            results.append(row)
    except KeyboardInterrupt:
        print(C.c(C.Y, "\n[!] Interrupted - saving what we have."))

    hits = [r for r in results if r["total"]]
    meta = {
        "tool": "shodan-recon", "version": __version__, "developer": "Rishu Rana",
        "target": target, "generated": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "queries_run": len(results), "queries_with_hits": len(hits), "fetched": args.fetch,
    }

    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    outdir = Path(args.output) / f"{target}_{stamp}"
    files = write_outputs(outdir, target, fmts, results, hosts, subdomains, meta)

    print(f"\n[+] Done. {len(hits)}/{len(results)} queries returned results; {len(hosts)} unique host:port fetched.")
    if hits:
        print(C.c(C.BOLD, "\n[+] Top hits:"))
        for r in sorted(hits, key=lambda x: -x["total"])[:10]:
            print(f"    {r['total']:>6}  [{r['category']}] {r['query']}")
    for f in files:
        print(f"[+] Saved: {f}")
    if not args.fetch and hits:
        print(C.c(C.CY, "\n[i] Re-run with --fetch to download the actual hosts behind the hits."))


if __name__ == "__main__":
    main()
