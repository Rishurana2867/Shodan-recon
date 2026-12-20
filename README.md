# Shodan Recon

Passive attack-surface discovery for a domain using the Shodan API. Runs a curated library of
~150 Shodan dorks (admin panels, staging envs, DevOps dashboards, API docs, debug pages,
directory listings, exposed DB/remote ports, tech stack, TLS issues, CVEs, cloud storage,
HTTP status) and saves the results as JSON, CSV and a Markdown report.

**Developer:** Rishu Rana
**GitHub:** [Rishurana2867](https://github.com/Rishurana2867) | **X:** [@Rishurana2867](https://x.com/Rishurana2867) | **LinkedIn:** [rishurana2867](https://linkedin.com/in/rishurana2867)

> Use only on assets you own or that are in scope of a bug bounty program / written authorization.

## Install

```bash
git clone https://github.com/Rishurana2867/shodan-recon.git
cd shodan-recon
pip install -r requirements.txt
export SHODAN_API_KEY="your_key_here"
chmod +x shodan_recon.py
```

## Usage

```bash
./shodan_recon.py example.com                    # count-only scan, uses no query credits
./shodan_recon.py                                # prompts for the domain
./shodan_recon.py example.com --fetch            # also download hosts behind each hit
./shodan_recon.py example.com --fetch --max-pages 3 --dns
./shodan_recon.py example.com -c admin_panels,devops_monitoring,databases_cache
./shodan_recon.py example.com --custom-queries custom_queries.example.txt
./shodan_recon.py example.com --favicon-hash -1234567890
./shodan_recon.py --list-categories
```

| Flag | Description |
|---|---|
| `-k, --key` | API key (or `SHODAN_API_KEY` env var) |
| `-c, --categories` | Comma-separated categories (default: all) |
| `--fetch` | Download matching hosts (1 query credit per page of 100) |
| `--max-pages` | Pages per query with `--fetch` (default 1) |
| `--dns` | Pull known subdomains from Shodan DNS |
| `--favicon-hash` | Add a favicon-hash query |
| `--custom-queries` | File with extra queries (`{t}` = target) |
| `-o, --output` | Output directory (default `shodan_recon_output`) |
| `--format` | `json,csv,md` |
| `--no-color` / `--no-banner` | Plain output without colors / without the ASCII logo (see ACCESSIBILITY.md) |
| `--delay` | Seconds between calls (default 1.1, Shodan allows 1 req/sec) |

Output goes to `shodan_recon_output/<target>_<timestamp>/` as `results.json`, `hosts.csv`, `report.md`.

## Notes

- Default mode uses Shodan's `/host/count` endpoint, which doesn't consume query credits.
  `--fetch` uses `/host/search`, which does.
- Some filters (`vuln:`, `has_vuln:`, DNS lookups) require a paid Shodan plan; those queries are
  reported as `SKIP` instead of crashing the run.
- Shodan only shows what it has already indexed. Treat results as leads and verify manually
  before reporting.

## License

MIT
