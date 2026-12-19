# gravyard · webtest

Web application security testing. Scope: apps you own, lab apps you run
yourself (DVWA, Juice Shop, WebGoat), or targets with written permission.
See [../SCOPE.md](../SCOPE.md). Every tool sends a small, bounded number of
requests and says so in its docstring.

## Tools

| Tool | Command | Status | Phase | Deps |
|------|---------|--------|-------|------|
| Subdomain enumerator | `gravyard webtest subdomain-enum` | ✅ | 1 | stdlib |
| Technology fingerprinter | `gravyard webtest fingerprint` | ✅ | 1 | stdlib |
| security.txt checker | `gravyard webtest security-txt` | ✅ | 1 | stdlib |
| robots.txt analyzer | `gravyard webtest robots` | ✅ | 1 | stdlib |
| HTTP header auditor | `gravyard webtest headers` | ✅ | 2 | stdlib |
| Cookie/session analyzer | `gravyard webtest cookies` | ✅ | 2 | stdlib |
| CORS tester | `gravyard webtest cors` | ✅ | 2 | stdlib |
| Clickjacking tester | `gravyard webtest clickjacking` | ✅ | 2 | stdlib |
| Cache security analyzer | `gravyard webtest cache` | ✅ | 2 | stdlib |
| Content-Type analyzer | `gravyard webtest content-type` | ✅ | 2 | stdlib |
| Directory brute-forcer | `gravyard webtest dirbrute` | ✅ | 3 | stdlib |
| Open redirect detector | `gravyard webtest redirect` | ✅ | 3 | stdlib |
| Path traversal tester | `gravyard webtest traversal` | ✅ | 3 | stdlib |
| Vulnerability mapper | `gravyard webtest vuln-map` | ✅ | 3 | stdlib |
| Form/input fuzzer | `gravyard webtest fuzz` | ✅ | 4 | stdlib |
| SQL injection tester | `gravyard webtest sqli` | ✅ | 4 | stdlib |
| XSS detector | `gravyard webtest xss` | ✅ | 4 | stdlib |
| API fuzz tester (REST/GraphQL) | `gravyard webtest api-fuzz` | ✅ | 4 | stdlib |
| Request smuggling analyzer | `gravyard webtest smuggle` | ✅ | 4 | stdlib |
| Authentication tester | `gravyard webtest auth` | ✅ | 5 | stdlib |
| Authorization/IDOR tester | `gravyard webtest authz` | ✅ | 5 | stdlib |
| Rate-limit tester | `gravyard webtest ratelimit` | ✅ | 5 | stdlib |
| WebSocket tester | `gravyard webtest ws` | ✅ | 5 | stdlib |
| Site analyzer & report | `gravyard webtest site` | ✅ | 6 | stdlib |
| Screenshot capture | `gravyard webtest screenshot` | ✅ | 6 | playwright/chromium/firefox binary |

## Examples

```sh
gravyard webtest subdomain-enum --domain in-scope.example
gravyard webtest fingerprint --url http://localhost:8080/
gravyard webtest headers --url http://localhost:8080/          # exit 1 on HIGH findings
gravyard webtest cookies --url http://localhost:8080/login
gravyard webtest cors --url http://localhost:8080/api
gravyard webtest clickjacking --url http://localhost:8080/ --poc poc.html
gravyard webtest cache --url http://localhost:8080/profile --cookie "session=abc"

# phase 3 — discovery (lab targets only)
gravyard webtest dirbrute --url http://localhost:8080 --wordlist common.txt --extensions php,bak
gravyard webtest redirect --url http://localhost:8080/go
gravyard webtest traversal --url http://localhost:8080/download --param file
gravyard webtest fingerprint --url http://localhost:8080 --json > fp.json
gravyard webtest vuln-map --input fp.json

# phase 6 — reporting
gravyard webtest site --url http://localhost:8080 --out report.html
gravyard webtest screenshot --url http://localhost:8080/login --out login.png
```

## Notes

- All tools share `webtest/http_client.py` (stdlib `urllib`): 3xx/4xx/5xx are
  returned as data, redirects are shown not followed, headers are
  lower-cased, Set-Cookie is preserved as a list.
- Auditors (`headers`, `cookies`, `cors`, `clickjacking`, `cache`) exit 1 on
  HIGH findings — usable as CI gates against your own apps.
- Tests run against `tests/lab_server.py`, a deliberately misconfigured +
  hardened lab app on an ephemeral local port. No test touches the network.
