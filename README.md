# Shodan Recon

**Passive attack-surface discovery for a domain, powered by the Shodan API.**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue)
![Version 1.0.0](https://img.shields.io/badge/version-1.0.0-orange)
![Passive recon](https://img.shields.io/badge/recon-passive-lightgrey)

Shodan Recon takes a domain, runs a curated library of **131 Shodan queries** against it, and tells you what Shodan has already indexed about that domain: admin panels, staging environments, exposed DevOps tools, API docs, debug pages, open databases, leaked-secret patterns, TLS problems and more. Results are saved as JSON, CSV and a Markdown report.

It is built for bug bounty hunters, pentesters and red teamers who are tired of typing the same dorks by hand on every target.

- **Developer:** Rishu Rana
- **GitHub:** [Rishurana2867](https://github.com/Rishurana2867)
- **X:** [@Rishurana2867](https://x.com/Rishurana2867)
- **LinkedIn:** [rishurana2867](https://linkedin.com/in/rishurana2867)

> **Authorized use only.** Run this tool only against assets you own or that are explicitly in scope of a bug bounty program or written authorization.

---

## Table of contents

- [How it works](#how-it-works)
- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Getting a Shodan API key](#getting-a-shodan-api-key)
- [Quick start](#quick-start)
- [All flags explained](#all-flags-explained)
- [Usage examples](#usage-examples)
- [Query categories](#query-categories)
- [Understanding the output](#understanding-the-output)
- [Credits and costs](#credits-and-costs)
- [Recommended workflow](#recommended-workflow)
- [Custom queries](#custom-queries)
- [Favicon hash search](#favicon-hash-search)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [Project structure](#project-structure)
- [Community and project health](#community-and-project-health)
- [Responsible use](#responsible-use)
- [Contributing and support](#contributing-and-support)
- [License](#license)

---

## How it works

Shodan Recon **never connects to your target**. It only asks Shodan what it already knows. Here is what happens during a run:

```
 you enter example.com
          |
          v
 1. Clean the input         (https://www.Example.com/path  ->  www.example.com)
          |
          v
 2. Check the API key       (shows your plan and remaining credits)
          |
          v
 3. Build the queries       (insert the domain into each template, 131 queries by default)
          |
          v
 4. Count results           (one free /host/count call per query)
          |
          v
 5. Fetch hosts (optional)  (--fetch: download the hosts behind each hit)
          |
          v
 6. Subdomains (optional)   (--dns: pull known subdomains from Shodan DNS)
          |
          v
 7. Save reports            (results.json, hosts.csv, report.md)
```

In more detail:

1. **Input cleanup.** Whatever you type (`example.com`, `https://example.com/login`, `WWW.Example.com`) is reduced to a plain hostname.
2. **API check.** The tool calls Shodan's `/api-info` to confirm your key works and prints your plan and credits.
3. **Query building.** Each query is a template such as `hostname:{t} http.title:"Grafana"`. The `{t}` placeholder is replaced with your domain, so it becomes `hostname:example.com http.title:"Grafana"`.
4. **Counting.** For every query the tool asks Shodan "how many results match?" using `/shodan/host/count`, which **does not use query credits**. This tells you quickly which categories light up.
5. **Fetching (only with `--fetch`).** For each query with at least one hit, the tool downloads the matching hosts through `/shodan/host/search`. This **costs 1 query credit per page** (100 results per page). The same `IP:port` found by several queries is merged into a single entry and tagged with every category it matched.
6. **Subdomains (only with `--dns`).** Asks Shodan's DNS endpoint for known subdomains of the domain.
7. **Reports.** Everything is saved to a timestamped folder, and the top hits are printed to your terminal.

The tool waits about 1.1 seconds between API calls to stay inside Shodan's rate limit (1 request per second), and automatically retries when Shodan answers "too many requests".

---

## Features

- 131 ready-made dorks across 16 categories, covering the most common recon targets
- **Count-only default mode** that costs no query credits
- Optional host download with deduplication and category tagging
- Subdomain discovery through Shodan DNS
- Pick only the categories you need, or add your own queries and favicon hash
- Exports to JSON, CSV and Markdown
- Handles plan limits gracefully: queries your plan can't run are marked `SKIP`, they don't crash the run
- Saves partial results if you stop it with `Ctrl+C`
- Works in plain terminals and with screen readers (`--no-color`, `--no-banner`, `NO_COLOR` support)
- One small dependency (`requests`)

---

## Requirements

- Python 3.8 or newer
- A Shodan account and API key (a free key works for many queries, see [Credits and costs](#credits-and-costs))
- Linux, macOS, or Windows with WSL

---

## Installation

```bash
git clone https://github.com/Rishurana2867/Shodan-recon.git
cd Shodan-recon
pip install -r requirements.txt
chmod +x shodan_recon.py
```

Optional: use a virtual environment so the dependency stays isolated.

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Set your API key. The environment variable is the safest option, because a key typed with `-k` can end up in your shell history:

```bash
export SHODAN_API_KEY="your_key_here"
```

To keep it across sessions, add that line to `~/.bashrc` or `~/.zshrc`.

---

## Getting a Shodan API key

1. Create an account at [shodan.io](https://www.shodan.io).
2. Open your **Account** page.
3. Copy the **API key** shown there.

Never commit your key to Git. The included `.gitignore` already excludes `.env` and the output folder.

---

## Quick start

```bash
./shodan_recon.py example.com
```

This runs every query in **count-only mode**, prints how many results Shodan has for each one, and saves a report. It costs no query credits.

A typical line of output looks like this:

```
[12/131]     41  hostname:example.com http.title:"Grafana"
[13/131]      0  hostname:example.com http.title:"Kibana"
[14/131]   SKIP  hostname:example.com vuln:CVE-2021-44228  403 Requires membership
```

- The number is how many results Shodan has for that query.
- `0` means nothing indexed for that query.
- `SKIP` means your plan can't run that filter, and the reason is shown next to it.

To see the actual hosts, add `--fetch`:

```bash
./shodan_recon.py example.com --fetch
```

If you run it without a domain, it asks for one:

```bash
./shodan_recon.py
[?] Enter target domain (e.g. example.com):
```

---

## All flags explained

| Flag | Default | What it does |
|---|---|---|
| `target` (positional) | asks you | The domain to investigate, e.g. `example.com`. URLs are cleaned up automatically. If you leave it out, the tool prompts for it. |
| `-k`, `--key` | `SHODAN_API_KEY` env var | Your Shodan API key. Prefer the environment variable so the key doesn't land in shell history. |
| `-c`, `--categories` | all categories | Comma-separated list of categories to run, e.g. `admin_panels,devops_monitoring`. Use this to save time and credits. See [Query categories](#query-categories). |
| `--list-categories` | off | Prints every category with its query count and exits. No API key needed. |
| `--fetch` | off | After counting, downloads the actual hosts behind every query that had hits. **Uses query credits** (1 per page). Without this flag the tool only counts. |
| `--max-pages` | `1` | With `--fetch`: how many pages of results to download per query. Each page holds up to 100 results and costs 1 credit. |
| `--dns` | off | Also asks Shodan DNS for known subdomains of the target. May need a paid plan. |
| `--favicon-hash` | none | Adds one extra query using a favicon hash scoped to your domain. See [Favicon hash search](#favicon-hash-search). |
| `--custom-queries` | none | Path to a text file with your own queries, one per line. Use `{t}` where the domain goes. See [Custom queries](#custom-queries). |
| `-o`, `--output` | `shodan_recon_output` | Folder where reports are saved. A sub-folder named `<domain>_<timestamp>` is created for each run. |
| `--format` | `json,csv,md` | Which report files to write. Any combination of `json`, `csv` and `md`, separated by commas. |
| `--delay` | `1.1` | Seconds to wait between API calls. Shodan allows 1 request per second, so avoid going lower than 1.0. |
| `--no-color` | off | Turns off colored output. Color also switches off automatically when output is piped or redirected, or when the `NO_COLOR` environment variable is set. |
| `--no-banner` | off | Hides the ASCII-art logo (it reads badly in screen readers). The developer details still print as text. |
| `--version` | | Prints the tool version and exits. |
| `-h`, `--help` | | Shows the built-in help. |

**Environment variables**

| Variable | Purpose |
|---|---|
| `SHODAN_API_KEY` | Your API key, used when `-k` isn't given |
| `NO_COLOR` | If set to anything, disables colored output |

---

## Usage examples

**Safe first look: count only, all categories (no credits used)**
```bash
./shodan_recon.py example.com
```

**Download the hosts behind every hit**
```bash
./shodan_recon.py example.com --fetch
```

**Go deeper: 3 pages per query plus subdomains**
```bash
./shodan_recon.py example.com --fetch --max-pages 3 --dns
```

**Only look for admin panels and DevOps tools**
```bash
./shodan_recon.py example.com -c admin_panels,devops_monitoring --fetch
```

**Only exposed databases and remote access ports**
```bash
./shodan_recon.py example.com -c databases_cache,remote_services --fetch
```

**Hunt for secrets and sensitive files**
```bash
./shodan_recon.py example.com -c sensitive_files,directory_listing,debug_errors --fetch
```

**Add your own queries**
```bash
./shodan_recon.py example.com --custom-queries custom_queries.example.txt
```

**Save only a Markdown report to a custom folder**
```bash
./shodan_recon.py example.com --fetch --format md -o ~/recon/example
```

**Plain output for screen readers or logs**
```bash
./shodan_recon.py example.com --no-color --no-banner > scan.log
```

**Pass the key directly (not recommended on shared machines)**
```bash
./shodan_recon.py example.com -k YOUR_API_KEY
```

**See all categories**
```bash
./shodan_recon.py --list-categories
```

---

## Query categories

Use these names with `-c`. In every query, `example.com` stands for your target domain.

| Category | Queries | What it looks for | Example query |
|---|---|---|---|
| `base` | 3 | Everything tied to the domain by hostname or TLS certificate | `hostname:example.com` |
| `admin_panels` | 14 | Admin, dashboard, login, SSO, phpMyAdmin, cPanel and similar pages | `hostname:example.com http.title:"Admin Panel"` |
| `environments` | 9 | Staging, dev, QA, UAT, sandbox and test systems | `hostname:example.com http.title:"Staging"` |
| `devops_monitoring` | 16 | Grafana, Kibana, Jenkins, Prometheus, GitLab, Portainer, Kubernetes Dashboard, Zabbix and more | `hostname:example.com http.title:"Jenkins"` |
| `api_docs` | 8 | Swagger UI, OpenAPI, Redoc, GraphQL, API explorers | `hostname:example.com http.title:"Swagger UI"` |
| `debug_errors` | 15 | Stack traces, debug mode, phpinfo, SQL errors, environment variable dumps | `hostname:example.com "stack trace"` |
| `directory_listing` | 6 | Open "Index of" listings, backup and upload folders, exposed `.git` | `hostname:example.com http.title:"Index of"` |
| `sensitive_files` | 7 | Pages containing secret-like text: `DB_PASSWORD`, AWS secret keys, private key headers, phpinfo, server-status | `hostname:example.com http.html:"DB_PASSWORD"` |
| `databases_cache` | 11 | MySQL, Postgres, MongoDB, Redis, Elasticsearch, Memcached, MSSQL, CouchDB, Docker API, Kubernetes API | `hostname:example.com port:6379` |
| `remote_services` | 6 | SSH, FTP, Telnet, SMTP, RDP, VNC | `hostname:example.com port:3389` |
| `alt_web_ports` | 5 | Web servers on non-standard ports: 8080, 8443, 8000, 8888, 9000 | `hostname:example.com port:8443` |
| `tech_stack` | 10 | Software fingerprints: nginx, Apache, IIS, WordPress, PHP, Tomcat, Elasticsearch and others | `hostname:example.com product:WordPress` |
| `ssl_tls` | 5 | HTTPS hosts, expired certificates, outdated SSL/TLS versions | `hostname:example.com ssl.cert.expired:true` |
| `vulns` | 5 | Hosts Shodan flags with known CVEs, including Log4Shell. Needs a paid plan. | `hostname:example.com has_vuln:true` |
| `cloud_storage` | 6 | References to S3, CloudFront, Google Cloud Storage, Azure Blob, Firebase, DigitalOcean Spaces | `hostname:example.com "amazonaws.com"` |
| `http_status` | 5 | Hosts by response code (200, 401, 403, 500) and hosts with screenshots | `hostname:example.com http.status:403` |

**Total: 131 queries.** Two extra sources can be added: `--favicon-hash` (1 query) and `--custom-queries` (as many as you like).

---

## Understanding the output

Each run creates a folder like `shodan_recon_output/example.com_20261224_153000/` with up to three files.

### `report.md` (human-readable report)

Contains:
- Run details: date, number of queries run, number with hits, number of unique hosts
- A **Subdomains** list (only with `--dns`)
- A **Query summary** table: category, query and result count for every query
- A **Hosts** table (only with `--fetch`): `IP:port` linked to its Shodan page, hostnames, product, page title, CVEs and the categories it matched

### `hosts.csv` (for spreadsheets)

One row per unique `IP:port`. Columns:

| Column | Meaning |
|---|---|
| `ip`, `port` | Where the service lives |
| `hostnames` | Hostnames Shodan associates with the IP |
| `org` | Organization that owns the IP range |
| `product` | Detected software, e.g. nginx |
| `http_title` | Page title, if it's a web service |
| `http_status` | HTTP status code |
| `ssl_cn` | Common name on the TLS certificate |
| `vulns` | CVEs Shodan associates with the service |
| `country` | Country of the IP |
| `categories` | Every category this host matched |
| `shodan_url` | Direct link to the host on Shodan |

### `results.json` (for scripts and tools)

Machine-readable file with four parts: `meta` (run details), `queries` (every query with its count or error), `hosts` (full host details, including banner snippet and timestamp) and `subdomains`.

> **Note:** In count-only mode (no `--fetch`) there are no host details, so `hosts.csv` has only its header row and the report shows just the query summary. Use `--fetch` when you want hosts.

### Terminal output

When the run finishes, the tool prints how many queries returned results, the top 10 queries by result count, and the paths of the saved files.

---

## Credits and costs

| Action | Endpoint | Query credits |
|---|---|---|
| Counting every query (default mode) | `/shodan/host/count` | **0** |
| `--fetch`, per page of 100 results | `/shodan/host/search` | **1 per page** |
| `--dns` | `/dns/domain/<domain>` | Depends on your plan |
| API key check at start | `/api-info` | 0 |

**Cost estimate for `--fetch`:** roughly `(number of queries with hits) x (--max-pages)` credits. If 20 queries have hits and `--max-pages` is 1, that's about 20 credits. This is why category filtering with `-c` is worth using.

**Free vs paid plans:** Some filters, such as `vuln:` and `has_vuln:`, and some features, such as DNS lookups, need a paid Shodan plan. On a free key those queries appear as `SKIP` with the reason shown. Shodan's pricing and limits can change, so check your account page for current numbers.

---

## Recommended workflow

1. **Survey (free).** Run count-only on all categories and see which ones have hits.
   ```bash
   ./shodan_recon.py target.com
   ```
2. **Focus.** Pick the categories that lit up, and fetch only those.
   ```bash
   ./shodan_recon.py target.com -c admin_panels,devops_monitoring,environments --fetch
   ```
3. **Map.** Add subdomains to see the wider surface.
   ```bash
   ./shodan_recon.py target.com --dns
   ```
4. **Review.** Open `report.md` or load `hosts.csv` in a spreadsheet and sort by category.
5. **Verify manually.** Visit each interesting host (in scope only), confirm it still exists, and check whether the exposure is real.
6. **Report responsibly.** Follow the program's rules and disclose privately to the affected organization.

---

## Custom queries

Create a text file with one query per line. Lines starting with `#` are comments, and blank lines are ignored. Use `{t}` for the target domain.

```text
# my_queries.txt
hostname:{t} http.title:"Jira"
hostname:{t} http.title:"Confluence"
hostname:{t} http.html:"api_key"
org:"Example Inc" port:9200
```

Run it:

```bash
./shodan_recon.py example.com --custom-queries my_queries.txt
```

Custom queries are tagged with the category `custom` in the reports. A query that doesn't contain `{t}` is run exactly as written, which is useful for searches by organization name or IP range. Duplicate queries are removed automatically.

---

## Favicon hash search

Many applications use a unique favicon, so a favicon hash can find related hosts even when the page title is hidden. Calculate the hash of the target's favicon (this needs the optional `mmh3` package):

```bash
pip install mmh3
```

```python
import codecs, mmh3, requests
r = requests.get("https://example.com/favicon.ico", timeout=10)
print(mmh3.hash(codecs.encode(r.content, "base64")))
```

Then use the number it prints:

```bash
./shodan_recon.py example.com --favicon-hash -1234567890
```

The query added is `hostname:example.com http.favicon.hash:<hash>`, so it only finds matches within the target's own hostnames. To search for the hash across all of Shodan, use a custom query without the `hostname:` part.

---

## Troubleshooting

| Problem | Likely cause and fix |
|---|---|
| `No API key. Use -k KEY or export SHODAN_API_KEY` | You haven't set the key. Run `export SHODAN_API_KEY="..."` or pass `-k`. |
| `API key check failed (401)` | The key is wrong or was regenerated. Copy it again from your Shodan account page. |
| Many `SKIP` lines with `403` or `402` | Your plan doesn't support those filters. Use a paid plan, or ignore them. |
| `Missing dependency. Run: pip install -r requirements.txt` | `requests` isn't installed. Run the pip command, preferably inside a virtual environment. |
| `Invalid domain` | Enter a domain with a dot, like `example.com`. IP addresses and bare names aren't accepted as targets. |
| Everything shows `0` | Shodan may not have indexed that domain, or it may use a different name for the hosts. Try the root domain, add `--dns` to see known subdomains, or try other tools. |
| Network errors or timeouts | Check your internet connection or proxy. The tool retries three times before giving up on a query. |
| Run takes a long time | It's about 131 queries at roughly 1 second each (2 to 3 minutes). Use `-c` to run fewer categories. |
| Garbled characters in the output | Use `--no-color --no-banner`, or make sure your terminal uses UTF-8. |
| `hosts.csv` only has a header | You ran without `--fetch`. Add `--fetch` to download host details. |

---

## FAQ

**Does this scan my target?**
No. It only queries Shodan's database. Your target never receives a connection from this tool.

**Does it find passwords and secrets?**
It finds pages that Shodan indexed and that contain secret-like text (for example `DB_PASSWORD` or a private key header). That is a lead, not proof. You must open the page, confirm what it contains, and make sure it is in scope.

**Why does a query show 0 results?**
Either Shodan hasn't indexed anything matching, or the asset isn't visible to Shodan. A zero does not mean the target is secure.

**Why might the results be outdated?**
Shodan data can be days, months or longer old. A host may have been fixed or removed since.

**Can I scan an IP range or a company name?**
The built-in queries are scoped to a domain. For other scopes, write your own queries and pass them with `--custom-queries`.

**Is it safe to run on a free plan?**
Yes. Count-only mode doesn't spend credits, and unsupported queries are skipped.

**Can I run it from a cron job or script?**
Yes. Pass the domain and key non-interactively, add `--no-color --no-banner`, and read `results.json`.

---

## Project structure

Tap any file name to open it.

| File | What it is |
|---|---|
| [shodan_recon.py](shodan_recon.py) | The tool itself (queries, API client, reports) |
| [requirements.txt](requirements.txt) | Dependency list (`requests`) |
| [custom_queries.example.txt](custom_queries.example.txt) | Sample file for `--custom-queries` |
| [README.md](README.md) | This file |
| [LICENSE](LICENSE) | MIT license |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Community standards |
| [SECURITY.md](SECURITY.md) | How to report vulnerabilities |
| [ACCESSIBILITY.md](ACCESSIBILITY.md) | Accessibility statement and reporting |
| [.gitignore](.gitignore) | Keeps API keys, `.env` and scan output out of Git |
| [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md) | Checklist shown on every new pull request |
| [.github/ISSUE_TEMPLATE/bug_report.md](.github/ISSUE_TEMPLATE/bug_report.md) | Template shown when opening a bug report |
| [.github/ISSUE_TEMPLATE/feature_request.md](.github/ISSUE_TEMPLATE/feature_request.md) | Template for feature ideas and new dorks |
| [.github/ISSUE_TEMPLATE/config.yml](.github/ISSUE_TEMPLATE/config.yml) | Disables blank issues, links to private security reporting |

<details>
<summary>Show as a folder tree</summary>

```
Shodan-recon/
├── shodan_recon.py
├── requirements.txt
├── custom_queries.example.txt
├── README.md
├── LICENSE
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── SECURITY.md
├── ACCESSIBILITY.md
├── .gitignore
└── .github/
    ├── PULL_REQUEST_TEMPLATE.md
    └── ISSUE_TEMPLATE/
        ├── bug_report.md
        ├── feature_request.md
        └── config.yml
```

</details>

To add new built-in queries, edit the `QUERIES` dictionary near the top of [shodan_recon.py](shodan_recon.py) and use `{t}` for the target domain.

---

## Community and project health

This repository includes the standard community files, so contributors know what to expect:

| File | Purpose |
|---|---|
| [README.md](README.md) | What the tool does, how it works, and how to use it |
| [LICENSE](LICENSE) | MIT license: free to use, modify and share |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to report bugs, suggest queries and send pull requests |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Expected behavior (based on Contributor Covenant 2.1) |
| [SECURITY.md](SECURITY.md) | How to privately report a vulnerability in the tool, and how to protect your API key |
| [ACCESSIBILITY.md](ACCESSIBILITY.md) | Accessibility commitments, known limitations and how to report a barrier |
| [.github/ISSUE_TEMPLATE/bug_report.md](.github/ISSUE_TEMPLATE/bug_report.md) | Guided template for bug reports (asks for command, output and environment) |
| [.github/ISSUE_TEMPLATE/feature_request.md](.github/ISSUE_TEMPLATE/feature_request.md) | Template for suggesting features or new Shodan dorks |
| [.github/ISSUE_TEMPLATE/config.yml](.github/ISSUE_TEMPLATE/config.yml) | Turns off blank issues and links people to private security reporting |
| [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md) | Checklist for pull requests (tests, no secrets, README updated, tool stays passive) |

---

## Responsible use

- Use this tool only on assets you own or that are in scope of a program or written authorization.
- Respect each program's scope, rules and rate limits.
- Treat the results as sensitive. Don't share or publish hosts or exposed data you find.
- Report findings privately to the affected organization.
- You are responsible for how you use this tool.

---

## Contributing and support

Bug reports, better dorks and feature ideas are welcome.

1. **Found a bug?** Open an issue with the **Bug report** template. Include the command you ran (use `example.com`, never a real target) and the error output. Never paste your API key.
2. **Have a better dork or a new feature?** Open an issue with the **Feature request** template to discuss it, or send a pull request. New queries go in the `QUERIES` dictionary in `shodan_recon.py` and must use the `{t}` placeholder.
3. **Sending a pull request?** The PR template has a short checklist. In particular: test it, keep secrets and real target names out, update the README if flags or categories change, and keep the tool passive.

More details are in [CONTRIBUTING.md](CONTRIBUTING.md).

- Found a security problem in the tool itself? See [SECURITY.md](SECURITY.md) and report it privately.
- Ran into an accessibility barrier? See [ACCESSIBILITY.md](ACCESSIBILITY.md).
- Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

If the project helps you, a star on the repository is appreciated.

---

## License

Released under the [MIT License](LICENSE).

---

**Built by Rishu Rana** | [GitHub](https://github.com/Rishurana2867) | [X](https://x.com/Rishurana2867) | [LinkedIn](https://linkedin.com/in/rishurana2867)
