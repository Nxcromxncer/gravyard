# gravyard · crawler

OSINT crawling & intelligence. Scope: sites you own, your home lab, or
targets with written permission. See [../SCOPE.md](../SCOPE.md).

Design rules across the category:

- **public source data only** — polite rate-limited GETs, robots.txt
  honoured by default (`--no-robots` for lab targets), nothing submitted,
  no injection, no brute force
- **scope-locked** — every request (redirects included) is checked against
  the seed's host / registrable domain; private & loopback addresses are
  refused unless `--allow-private` (SSRF guard)
- **no passwords, ever** — breach checks go through the authorized HIBP
  API paths (your own verified domain / one authorized address) and never
  touch password endpoints
- **results accumulate** — tools write JSON into `gravyard-crawler/<target>/`
  (disable per run with `--no-save`); `recon` runs the passive battery and
  `report` turns the store into a markdown/HTML report

## Tools

| Tool | Command | Deps |
|------|---------|------|
| Site crawler (BFS/DFS, robots-aware) | `gravyard crawler crawl` | requests, bs4 |
| Sitemap analyzer | `gravyard crawler sitemap` | requests |
| Email harvester | `gravyard crawler emails` | requests, bs4 |
| Social handle harvester | `gravyard crawler social` | requests, bs4 |
| URL extractor / categorizer | `gravyard crawler urls` | requests, bs4 |
| Endpoint collector (HTML+JS) | `gravyard crawler endpoints` | requests, bs4 |
| JavaScript analyzer (redacted) | `gravyard crawler js` | requests, bs4 |
| Metadata extractor (EXIF/PDF/OOXML) | `gravyard crawler metadata` | Pillow (images), PyMuPDF (pdf text) |
| Document collector | `gravyard crawler docs` | requests, bs4 |
| Document text extractor | `gravyard crawler doc-text` | PyMuPDF for PDF text; OOXML via stdlib |
| DNS intelligence | `gravyard crawler dns` | stdlib (raw UDP/TCP DNS) |
| WHOIS (RDAP) | `gravyard crawler whois` | requests (python-whois fallback) |
| Certificate transparency | `gravyard crawler ct` | requests (crt.sh) |
| IP intelligence | `gravyard crawler ip` | requests (ip-api, rdap.org) |
| Domain relationship mapper | `gravyard crawler domain-map` | requests (+networkx for --graphml) |
| Breach exposure (HIBP, authorized paths) | `gravyard crawler breach` | requests + API key |
| Shodan wrapper | `gravyard crawler shodan` | requests + API key |
| Censys wrapper | `gravyard crawler censys` | requests + API id/secret |
| Wayback Machine explorer | `gravyard crawler wayback` | requests |
| Wayback diff analyzer | `gravyard crawler wayback-diff` | requests |
| Search dork automation | `gravyard crawler dork` | requests (DDG keyless; Google CSE/Bing keyed) |
| Social OSINT aggregator | `gravyard crawler social-osint` | requests |
| Public repository intelligence | `gravyard crawler github` | requests (+token for code search) |
| RSS & news intelligence | `gravyard crawler rss` | requests |
| Technology intelligence | `gravyard crawler tech` | requests, bs4 |
| URL parameter analyzer | `gravyard crawler params` | requests, bs4 |
| External resource mapper | `gravyard crawler resources` | requests, bs4 |
| Website change monitor | `gravyard crawler change-monitor` | requests |
| Passive OSINT battery + report | `gravyard crawler recon` | requests, bs4 |
| OSINT report generator | `gravyard crawler report` | stdlib |
| Result exporter (csv/md/xlsx) | `gravyard crawler export` | stdlib (openpyxl for xlsx) |

Install extras: `pip install -e ".[crawler]"` (requests + bs4), plus
optional `[crawler-docs]` (PyMuPDF, openpyxl) and `[crawler-graph]`
(networkx). Everything degrades gracefully without the optional ones.

## Examples

```sh
# crawl fundamentals
gravyard crawler crawl https://in-scope.example --depth 3
gravyard crawler crawl https://in-scope.example --mode dfs --max-pages 100 --json
gravyard crawler sitemap https://in-scope.example

# extraction
gravyard crawler emails https://in-scope.example --depth 2
gravyard crawler social https://in-scope.example
gravyard crawler urls https://in-scope.example                # categorized inventory
gravyard crawler endpoints https://in-scope.example           # HTML+JS API map
gravyard crawler js https://in-scope.example                  # redacted secret flags
gravyard crawler metadata ./documents/                        # EXIF / PDF / OOXML
gravyard crawler docs https://in-scope.example --download ./docs/
gravyard crawler doc-text ./docs/report.pdf

# domain intelligence (passive)
gravyard crawler dns example.org
gravyard crawler whois example.org
gravyard crawler ct example.org
gravyard crawler ip example.org
gravyard crawler domain-map example.org --graphml map.graphml

# external intelligence (your own keys/accounts)
gravyard crawler wayback example.org
gravyard crawler wayback get https://in-scope.example/old-page --timestamp 2019
gravyard crawler wayback-diff https://in-scope.example/ --from 2019
gravyard crawler dork "site:in-scope.example ext:pdf"
SHODAN_API_KEY=... gravyard crawler shodan search "hostname:in-scope.example"
CENSYS_API_ID=... CENSYS_API_SECRET=... gravyard crawler censys search "in-scope.example"
HIBP_API_KEY=... gravyard crawler breach --domain my-verified-domain.example
GITHUB_TOKEN=... gravyard crawler github myorg --kind code --preset env-files

# analysis
gravyard crawler tech https://in-scope.example
gravyard crawler params https://in-scope.example --depth 1
gravyard crawler resources https://in-scope.example
gravyard crawler change-monitor https://in-scope.example/status --exit-changed

# aggregation + reporting
gravyard crawler recon example.org --html report.html
gravyard crawler report --target example.org --stdout
gravyard crawler export gravyard-crawler/example.org/urls.json --format csv
```

## Structure

```
crawler/
├── core/           # request_manager, scope_manager, rate_limiter,
│                   # html_extract (bs4 → stdlib fallback), storage
├── engine/         # crawler (BFS/DFS core), bfs, dfs, robots, sitemap, url_manager
├── extraction/     # email, social, urls, endpoints, js, metadata, docs, doc-text
├── domain/         # dns (raw wire protocol), whois (RDAP), ct, ip, domain-map
├── intelligence/   # breach, shodan, censys, wayback, dork, social-osint, github, rss
├── analysis/       # wayback_diff, change_monitor, technology, parameters, resources
└── reporting/      # recon aggregator, osint_report, export
```

## Configuration

`gravyard.toml` (see `core/config.py`) can hold defaults:

```toml
[crawler]
user_agent = "my-osint-bot/1.0 (contact: me@example.org)"
output_dir = "/path/to/gravyard-crawler"
shodan_api_key = "..."
censys_api_id = "..."
censys_api_secret = "..."
hibp_api_key = "..."
github_token = "..."
```

Keys via environment (`SHODAN_API_KEY`, `CENSYS_API_ID/SECRET`,
`HIBP_API_KEY`, `GITHUB_TOKEN`, `GOOGLE_API_KEY`+`GOOGLE_CSE_ID`,
`BING_API_KEY`) or flags take precedence.
