"""A small lab site for crawler tests — stdlib http.server, in-thread.

Mirrors tests/lab_server.py (which serves webtest) but with the pages the
crawler needs: multi-page link structure, emails (plain, mailto and
obfuscated), social links, an app.js with endpoints/config, robots.txt
with a disallow + sitemap, sitemap.xml, a PDF with metadata, a redirect
chain and an out-of-scope redirect. Start with start_lab() and request
http://127.0.0.1:<port>/... — no external network is touched.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MIN_PDF = (
    b"%PDF-1.4\n"
    b"1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
    b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
    b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\n"
    b"trailer<</Root 1 0 R/Info<</Author (Alice Author) /Producer (gravyard-lab) "
    b"/CreationDate (D:20240101000000)>>>>\n"
    b"%%EOF\n"
)

APP_JS = """
// gravyard crawler lab app
fetch("/api/v1/users");
axios.get("/api/v2/items.json");
const config = { apiKey: "abcd1234efgh5678", endpoint: "/internal/admin/panel" };
loadScript("https://cdn.thirdparty.example/lib.js");
"""

INDEX_HTML = """<!doctype html>
<html><head><meta name="generator" content="GravySite 1.0"><title>lab index</title>
<link rel="stylesheet" href="/style.css"><link rel="alternate" type="application/rss+xml" href="/feed.xml">
</head><body>
<h1>lab</h1>
<a href="/about">about</a>
<a href="/contact">contact</a>
<a href="/page?q=hello&amp;lang=en">paged</a>
<a href="/report.pdf">annual report</a>
<a href="https://external.example/page">external page</a>
<a href="https://github.com/lab-admin">github</a>
<a href="https://x.com/lab_account">x</a>
<a href="https://www.linkedin.com/in/lab-person/">linkedin</a>
<a href="https://github.com/features">github features (not a profile)</a>
<a href="mailto:info@lab.test">mail us</a>
<script src="/app.js"></script>
<script src="https://cdn.thirdparty.example/analytics.js"></script>
<img src="/logo.png" alt="logo">
<p>write to team [at] lab [dot] test anytime</p>
</body></html>"""

ABOUT_HTML = """<!doctype html>
<html><head><title>about</title></head><body>
<a href="/">home</a><a href="/contact">contact</a>
<a href="/redirect">redirect</a>
<a href="/private/secret">secret area (robots disallowed)</a>
<a href="/go-external">bounce out</a>
</body></html>"""

CONTACT_HTML = """<!doctype html>
<html><head><title>contact</title></head><body>
<p>email support@lab.test or use mailto:hello@lab.test</p>
<a href="/">home</a>
</body></html>"""

PAGE_HTML = """<!doctype html>
<html><head><title>paged</title></head><body>
<p>search results</p><a href="/">home</a>
</body></html>"""

ROBOTS_TXT = """User-agent: *
Disallow: /private/
Allow: /
Crawl-delay: 0
Sitemap: {base}/sitemap.xml
"""

SITEMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>{base}/</loc><lastmod>2026-01-01</lastmod><priority>1.0</priority></url>
  <url><loc>{base}/about</loc><lastmod>2026-01-02</lastmod></url>
  <url><loc>{base}/contact</loc><lastmod>2026-01-03</lastmod></url>
  <url><loc>{base}/report.pdf</loc><lastmod>2026-01-04</lastmod></url>
</urlset>"""

FEED_XML = """<?xml version="1.0"?>
<rss version="2.0"><channel><title>lab feed</title>
<item><title>first post</title><link>{base}/about</link><pubDate>Mon, 02 Feb 2026 10:00:00 GMT</pubDate></item>
<item><title>second post</title><link>{base}/contact</link><pubDate>Tue, 03 Feb 2026 10:00:00 GMT</pubDate></item>
</channel></rss>"""

_tick = {"count": 0}


class LabHandler(BaseHTTPRequestHandler):
    server_version = "gravyard-crawler-lab/1.0"
    sys_version = ""

    def _send(self, status: int, headers: dict, body) -> None:
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _dynamic(self, path: str) -> tuple[int, dict, bytes] | None:
        if path == "/tick":
            _tick["count"] += 1
            return 200, {"Content-Type": "text/html; charset=utf-8"}, \
                f"<html><body><p>version {_tick['count']}</p><p>stable line</p></body></html>"
        if path == "/go-external":
            return 302, {"Location": "https://external.example/evil"}, b""
        if path == "/redirect":
            return 302, {"Location": "/final"}, b""
        if path == "/api/v1/users":
            return 200, {"Content-Type": "application/json"}, b'{"users": []}'
        return None

    def do_GET(self):
        base = f"http://127.0.0.1:{self.server.server_port}"
        path = self.path.split("?")[0]
        dynamic = self._dynamic(path)
        if dynamic:
            self._send(*dynamic)
            return
        routes = {
            "/": (200, {"Content-Type": "text/html; charset=utf-8"}, INDEX_HTML),
            "/about": (200, {"Content-Type": "text/html; charset=utf-8"}, ABOUT_HTML),
            "/contact": (200, {"Content-Type": "text/html; charset=utf-8"}, CONTACT_HTML),
            "/page": (200, {"Content-Type": "text/html; charset=utf-8"}, PAGE_HTML),
            "/final": (200, {"Content-Type": "text/html; charset=utf-8"},
                       "<html><body><p>landed</p></body></html>"),
            "/app.js": (200, {"Content-Type": "application/javascript"}, APP_JS),
            "/style.css": (200, {"Content-Type": "text/css"}, "body{color:#222}"),
            "/logo.png": (200, {"Content-Type": "image/png"},
                          b"\x89PNG\r\n\x1a\n" + b"0" * 64),
            "/report.pdf": (200, {"Content-Type": "application/pdf"}, MIN_PDF),
            "/private/secret": (200, {"Content-Type": "text/html"},
                                "<html><body>secret</body></html>"),
            "/robots.txt": (200, {"Content-Type": "text/plain"},
                            ROBOTS_TXT.format(base=base)),
            "/sitemap.xml": (200, {"Content-Type": "application/xml"},
                             SITEMAP_XML.format(base=base)),
            "/feed.xml": (200, {"Content-Type": "application/rss+xml"},
                          FEED_XML.format(base=base)),
        }
        entry = routes.get(path)
        if entry:
            self._send(*entry)
            return
        self._send(404, {"Content-Type": "text/plain"}, b"not found")

    def log_message(self, *args):  # silence test output
        pass


def start_lab() -> tuple[str, ThreadingHTTPServer]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return f"http://127.0.0.1:{server.server_port}", server
