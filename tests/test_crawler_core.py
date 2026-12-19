"""Pure-function tests for the gravyard crawler package — fully offline."""

import io
import json
import struct
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from crawler.analysis import parameter_analyzer, resource_mapper, technology_intel
from crawler.analysis.change_monitor import _sha256
from crawler.analysis.wayback_diff import diff_versions
from crawler.core.html_extract import extract_page, html_to_text
from crawler.core.rate_limiter import RateLimiter
from crawler.core.request_manager import FetchResult
from crawler.core.scope_manager import (
    ScopeManager, host_is_private, ip_is_private, registrable_domain,
)
from crawler.core.storage import ResultStore
from crawler.domain import whois_lookup
from crawler.domain.dns_intel import parse_response, _encode_query
from crawler.domain.ct_explorer import _parse_names
from crawler.extraction.document_extractor import parse_pdf_info, parse_ooxml_properties
from crawler.extraction.email_harvester import (
    deobfuscate, find_emails, normalize_mailtos,
)
from crawler.extraction.endpoint_collector import classify, extract_endpoints
from crawler.extraction.js_analyzer import analyze_js, redact
from crawler.extraction.social_harvester import extract_social, handle_from_url
from crawler.extraction.url_extractor import categorize, summarize
from crawler.engine.robots import Robots, parse_robots
from crawler.engine.url_manager import BfsFrontier, DfsFrontier, normalize
from crawler.engine.sitemap import parse_sitemap_xml
from crawler.intelligence.search_dorker import _clean_html, _unwrap_ddg
from crawler.intelligence.rss_intel import parse_feed, autodiscover
from crawler.reporting import export as exporter
from crawler.reporting.osint_report import build_markdown, markdown_to_html


class TestRateLimiter(unittest.TestCase):
    def test_spacing(self):
        limiter = RateLimiter(default_delay=0.15)
        start = time.monotonic()
        limiter.wait("example.org")
        limiter.wait("example.org")
        self.assertGreaterEqual(time.monotonic() - start, 0.14)

    def test_per_host_independence(self):
        limiter = RateLimiter(default_delay=1.0)
        limiter.set_delay("slow.example", 0.2)
        self.assertEqual(limiter.delay_for("fast.example"), 1.0)
        self.assertEqual(limiter.delay_for("slow.example"), 0.2)


class TestScope(unittest.TestCase):
    def test_registrable(self):
        self.assertEqual(registrable_domain("www.example.com"), "example.com")
        self.assertEqual(registrable_domain("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(registrable_domain("x.y.github.io"), "y.github.io")

    def test_private_hosts(self):
        self.assertTrue(host_is_private("localhost", resolve=False))
        self.assertTrue(host_is_private("127.0.0.1", resolve=False))
        self.assertTrue(host_is_private("192.168.1.4", resolve=False))
        self.assertTrue(ip_is_private("::1"))
        self.assertFalse(host_is_private("example.com", resolve=False))
        self.assertTrue(host_is_private("router.local", resolve=False))

    def test_scope_allows(self):
        scope = ScopeManager(["https://sub.example.com"])
        self.assertTrue(scope.allows("https://sub.example.com/a")[0])
        self.assertFalse(scope.allows("https://other.com/a")[0])
        self.assertFalse(scope.allows("https://deep.sub.example.com/a")[0])  # strict host
        self.assertFalse(scope.allows("ftp://sub.example.com")[0])

    def test_scope_subdomains_mode(self):
        scope = ScopeManager(["https://example.com"], include_subdomains=True)
        self.assertTrue(scope.allows("https://deep.sub.example.com/a")[0])
        self.assertFalse(scope.allows("https://notexample.com")[0])

    def test_private_refused(self):
        scope = ScopeManager(["https://10.0.0.1"], allow_offline=True)
        ok, reason = scope.allows("https://10.0.0.1/admin")
        self.assertFalse(ok)
        self.assertIn("private", reason)


class TestUrlManager(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize("HTTPS://Example.com:443/a#frag"),
                         "https://example.com/a")
        self.assertEqual(normalize("/rel", "https://example.com/base/x"),
                         "https://example.com/rel")
        self.assertEqual(normalize("http://example.com:80/"), "http://example.com/")
        self.assertIsNone(normalize("mailto:a@b.c"))
        self.assertIsNone(normalize("javascript:void(0)"))
        self.assertIsNone(normalize("notaurl"))

    def test_frontiers(self):
        bfs = BfsFrontier()
        bfs.add("a", 0)
        bfs.add("b", 1)
        self.assertEqual(bfs.pop(), ("a", 0))
        dfs = DfsFrontier()
        dfs.add_many(["a", "b", "c"], 1)
        self.assertEqual(dfs.pop(), ("a", 1))  # reversed push → first link first


class TestRobots(unittest.TestCase):
    TEXT = """User-agent: *
Disallow: /private/
Disallow: /admin
Allow: /admin/public
Crawl-delay: 2.5
Sitemap: https://example.com/sitemap.xml

User-agent: BadBot
Disallow: /
"""

    def test_parse(self):
        groups = parse_robots(self.TEXT)
        self.assertEqual(len(groups), 2)
        self.assertEqual(groups[0].disallow, ["/private/", "/admin"])
        self.assertEqual(groups[0].crawl_delay, 2.5)

    def test_can_fetch(self):
        robots = Robots(self.TEXT)
        self.assertTrue(robots.can_fetch("https://example.com/about"))
        self.assertFalse(robots.can_fetch("https://example.com/private/secret"))
        self.assertFalse(robots.can_fetch("https://example.com/admin/panel"))
        self.assertTrue(robots.can_fetch("https://example.com/admin/public/page"))
        self.assertFalse(robots.can_fetch("https://example.com/anything", "BadBot"))

    def test_missing_robots_allows(self):
        robots = Robots(None, found=False)
        self.assertTrue(robots.can_fetch("https://example.com/"))
        self.assertFalse(robots.found)


class TestEmails(unittest.TestCase):
    def test_deobfuscate(self):
        self.assertEqual(deobfuscate("a [at] b [dot] com"), "a@b.com")
        self.assertEqual(deobfuscate("a(at)b(dot)com"), "a@b.com")
        self.assertEqual(deobfuscate("a%40b.com"), "a@b.com")

    def test_find(self):
        text = ("alice@lab.example bob [at] lab [dot] test icon@2x.png "
                "sentry@sentry.io CAROL@Example.Co.UK")
        found = find_emails(text)
        self.assertIn("alice@lab.example", found)
        self.assertIn("bob@lab.test", found)
        self.assertIn("carol@example.co.uk", found)
        self.assertNotIn("icon@2x.png", found)
        self.assertNotIn("sentry@sentry.io", found)  # noise domain
        self.assertIn("sentry@sentry.io", find_emails(text, include_noise=True))

    def test_mailtos(self):
        self.assertEqual(normalize_mailtos(["mailto:a@b.c?subject=x"]), ["a@b.c"])


class TestSocial(unittest.TestCase):
    def parse_links(self, hrefs):
        parsed = {"links": [{"href": h, "text": "", "rel": ""} for h in hrefs]}
        return extract_social(parsed, "http://x/")

    def test_profiles(self):
        found = self.parse_links([
            "https://github.com/octocat",
            "https://x.com/handle_1",
            "https://www.linkedin.com/in/lab-person/",
            "https://t.me/labnews",
            "https://youtube.com/@labchannel",
        ])
        by_platform = {s["platform"]: s["handle"] for s in found}
        self.assertEqual(by_platform["github"], "octocat")
        self.assertEqual(by_platform["x"], "handle_1")
        self.assertEqual(by_platform["linkedin"], "lab-person")
        self.assertEqual(by_platform["telegram"], "labnews")
        self.assertEqual(by_platform["youtube"], "@labchannel")

    def test_reserved_paths_ignored(self):
        self.assertIsNone(handle_from_url("github", "https://github.com/features"))


class TestUrlExtractor(unittest.TestCase):
    def test_categorize(self):
        self.assertEqual(categorize("https://x.com/a/b.pdf", "x.com"),
                         {"url": "https://x.com/a/b.pdf", "category": "internal",
                          "type": "document"})
        self.assertEqual(categorize("https://cdn.y.com/j.js", "x.com")["category"],
                         "external")
        self.assertEqual(categorize("mailto:a@b.c", "x.com")["type"], "mailto")
        self.assertEqual(categorize("https://x.com/feed.xml", "x.com")["type"], "feed")

    def test_summarize(self):
        rows = [categorize(u, "x.com") for u in
                ("https://x.com/a", "https://x.com/b.pdf", "https://y.com/c")]
        summary = summarize(rows)
        self.assertEqual(summary["total_unique"], 3)
        self.assertIn("https://x.com/b.pdf", summary["documents"])


class TestEndpoints(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(classify("https://x.com/api/v1/users"), "api")
        self.assertEqual(classify("https://x.com/graphql"), "graphql")
        self.assertEqual(classify("https://x.com/data.json"), "document")
        self.assertEqual(classify("https://x.com/static/logo.png"), "asset")

    def test_extract(self):
        text = ('fetch("/api/v1/users"); var u = "/api/v2/items.json"; '
                'var img = "/logo.png"; var ext = "https://api.third.example/v2/x";')
        endpoints = extract_endpoints(text, "https://x.com")
        absolute = [e for e in endpoints]
        self.assertIn("https://x.com/api/v1/users", absolute)
        self.assertIn("https://x.com/api/v2/items.json", absolute)
        self.assertIn("https://api.third.example/v2/x", absolute)
        self.assertNotIn("https://x.com/logo.png", absolute)  # asset skipped


class TestJsAnalyzer(unittest.TestCase):
    def test_redact(self):
        self.assertEqual(redact("abcd1234efgh"), "abcd…")

    def test_analyze(self):
        result = analyze_js(
            'const cfg={apiKey:"abcd1234efgh5678"};'
            'fetch("/internal/admin/panel");'
            'var u="https://cdn.example.net/lib.js";'
            "//# sourceMappingURL=app.js.map")
        self.assertEqual(result["potential_secrets"][0]["value_preview"], "abcd…")
        self.assertIn("/internal/admin/panel", result["routes"])
        self.assertIn("https://cdn.example.net/lib.js", result["urls"])
        self.assertEqual(result["source_map"], "app.js.map")


class TestDocuments(unittest.TestCase):
    def test_pdf_info(self):
        info = parse_pdf_info(b"/Author (Alice Author) /Producer (gravyard-lab) "
                              b"/CreationDate (D:20240101000000)")
        self.assertEqual(info["Author"], "Alice Author")
        self.assertEqual(info["Producer"], "gravyard-lab")

    def test_ooxml_properties(self):
        import zipfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "doc.docx"
            with zipfile.ZipFile(path, "w") as bundle:
                bundle.writestr("docProps/core.xml",
                                "<?xml version='1.0'?><cp:coreProperties "
                                "xmlns:cp='x' xmlns:dc='y' xmlns:dcterms='z'>"
                                "<dc:creator>Alice</dc:creator>"
                                "<dcterms:created>2024-01-01T00:00:00Z</dcterms:created>"
                                "</cp:coreProperties>")
                bundle.writestr("word/document.xml",
                                "<w:document><w:body><w:p>Hello secret doc</w:p>"
                                "</w:body></w:document>")
            props = parse_ooxml_properties(path)
            self.assertEqual(props.get("creator"), "Alice")


class TestSitemap(unittest.TestCase):
    def test_urlset(self):
        entries, children = parse_sitemap_xml(
            "<urlset><url><loc>https://x.com/a</loc><lastmod>2026-01-01</lastmod></url>"
            "<url><loc>https://x.com/b</loc></url></urlset>")
        self.assertEqual([e["loc"] for e in entries], ["https://x.com/a",
                                                       "https://x.com/b"])
        self.assertEqual(children, [])

    def test_index(self):
        entries, children = parse_sitemap_xml(
            "<sitemapindex><sitemap><loc>https://x.com/s1.xml</loc></sitemap>"
            "</sitemapindex>")
        self.assertEqual(children, ["https://x.com/s1.xml"])

    def test_namespaced(self):
        ns = "http://www.sitemaps.org/schemas/sitemap/0.9"
        entries, _ = parse_sitemap_xml(
            f'<urlset xmlns="{ns}"><url><loc>https://x.com/a</loc></url></urlset>')
        self.assertEqual(len(entries), 1)


class TestStorage(unittest.TestCase):
    def test_save_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ResultStore(tmp)
            path = store.save("dns", "example.org", {"addresses": ["1.2.3.4"]})
            self.assertTrue(path.exists())
            self.assertIn("_meta", json.loads(path.read_text()))
            loaded = store.load_all("example.org")
            self.assertIn("dns", loaded)
            self.assertEqual(loaded["dns"]["data"]["addresses"], ["1.2.3.4"])

    def test_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ResultStore(tmp, enabled=False)
            self.assertIsNone(store.save("dns", "example.org", {}))


class TestDnsWire(unittest.TestCase):
    def test_encode_query(self):
        packet = _encode_query("example.com", 1)
        self.assertEqual(struct.unpack(">H", packet[2:4])[0], 0x0100)  # RD set
        self.assertIn(b"\x07example\x03com\x00", packet)

    def _response(self) -> bytes:
        header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 3, 0, 0)
        question = b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
        a_rr = b"\xC0\x0C" + struct.pack(">HHIH", 1, 1, 300, 4) + bytes([1, 2, 3, 4])
        cname_rdata = b"\x03www" + b"\xC0\x0C"
        cname_rr = b"\xC0\x0C" + struct.pack(">HHIH", 5, 1, 60, len(cname_rdata)) + cname_rdata
        txt_data = bytes([11]) + b"hello world"
        txt_rr = b"\xC0\x0C" + struct.pack(">HHIH", 16, 1, 30, len(txt_data)) + txt_data
        return header + question + a_rr + cname_rr + txt_rr

    def test_parse_response(self):
        records = parse_response(self._response())
        by_type = {r["type"]: r for r in records}
        self.assertEqual(by_type["A"]["value"], "1.2.3.4")
        self.assertEqual(by_type["A"]["name"], "example.com")
        self.assertEqual(by_type["CNAME"]["value"], "www.example.com")  # via pointer
        self.assertEqual(by_type["TXT"]["value"], "hello world")

    def test_soa_parse(self):
        header = struct.pack(">HHHHHH", 1, 0x8180, 1, 1, 0, 0)
        question = b"\x07example\x03com\x00" + struct.pack(">HH", 6, 1)
        soa_rdata = (b"\xC0\x0C\xC0\x0C" +
                     struct.pack(">IIIII", 2026010101, 7200, 3600, 1209600, 300))
        soa_rr = b"\xC0\x0C" + struct.pack(">HHIH", 6, 1, 3600, len(soa_rdata)) + soa_rdata
        records = parse_response(header + question + soa_rr)
        self.assertIn("serial=2026010101", records[0]["value"])


class TestCtAndWhois(unittest.TestCase):
    def test_parse_names(self):
        names = _parse_names({"common_name": "*.example.org",
                              "name_value": "example.org\nwww.example.org\n"})
        self.assertEqual(names, ["example.org", "www.example.org"])
        self.assertNotIn("*.example.org", names)

    def test_parse_rdap(self):
        data = {
            "ldhName": "EXAMPLE.ORG",
            "status": ["client transfer prohibited"],
            "events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                       {"eventAction": "expiration", "eventDate": "2027-01-01T00:00:00Z"}],
            "nameservers": [{"ldhName": "NS1.EXAMPLE.ORG"}],
            "secureDNS": {"delegationSigned": True},
            "entities": [{"roles": ["registrar"],
                          "vcardArray": ["vcard", [["fn", {}, "text", "Reseller LLC"],
                                                   ["email", {}, "text", "abuse@reseller.example"]]],
                          "publicIds": [{"type": "IANA Registrar ID", "identifier": "999"}]}],
        }
        record = whois_lookup.parse_rdap(data)
        self.assertEqual(record["domain"], "example.org")
        self.assertEqual(record["registrar"], "Reseller LLC")
        self.assertEqual(record["registrar_iana_id"], "999")
        self.assertEqual(record["expiration"], "2027-01-01T00:00:00Z")
        self.assertEqual(record["abuse_contact"], "abuse@reseller.example")
        self.assertTrue(record["dnssec"])


class TestAnalysis(unittest.TestCase):
    def test_tech_detect(self):
        headers = {"server": "nginx/1.14.0", "x-powered-by": "PHP/7.2.34"}
        body = ('<meta name="generator" content="WordPress 6.4">'
                '<script src="/wp-content/themes/x.js"></script>'
                '<script src="/_next/static/chunk.js"></script>')
        results = technology_intel.detect(headers, body, cookies=["PHPSESSID=a"])
        techs = {t["technology"] for t in results["technologies"]}
        self.assertIn("WordPress", techs)
        self.assertIn("Next.js", techs)
        self.assertTrue(any("nginx/1.14.0" in json.dumps(v)
                            for v in results["exposed_versions"]))

    def test_params(self):
        results = parameter_analyzer.analyze([
            "https://x.com/search?q=hello&lang=en",
            "https://x.com/jump?url=https://evil.example",
            "https://x.com/plain",
        ])
        names = {p["parameter"] for p in results["parameters"]}
        self.assertEqual(names, {"q", "lang", "url"})
        flagged = {p["parameter"] for p in results["parameters"] if p["interesting"]}
        self.assertIn("url", flagged)
        self.assertNotIn("q", flagged)

    def test_resource_map(self):
        html = ('<script src="/app.js" integrity="sha384-abc"></script>'
                '<script src="https://cdn.third.example/lib.js"></script>'
                '<link rel="stylesheet" href="/style.css">')
        results = resource_mapper.map_resources(html, "https://x.com/", "x.com")
        origins = {e["origin"]: e for e in results["origins"]}
        self.assertTrue(origins["x.com"]["first_party"])
        self.assertFalse(origins["cdn.third.example"]["first_party"])
        self.assertEqual(results["sri_attributes"], 1)
        self.assertEqual(results["third_party_count"], 1)

    def test_wayback_diff(self):
        result = diff_versions("one\ntwo\nthree", "one\nTWO\nthree\nfour")
        self.assertTrue(result["changed"])
        self.assertEqual(result["lines_added"], 2)
        self.assertEqual(result["lines_removed"], 1)
        self.assertLess(result["similarity"], 1.0)

    def test_change_monitor_sha(self):
        self.assertEqual(_sha256(b"a"), _sha256(b"a"))
        self.assertNotEqual(_sha256(b"a"), _sha256(b"b"))


class TestIntelPure(unittest.TestCase):
    def test_ddg_unwrap_and_clean(self):
        self.assertEqual(_unwrap_ddg("https://duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fa"),
                         "https://example.com/a")
        self.assertEqual(_clean_html("<b>Title</b> &amp; more"), "Title & more")

    def test_rss(self):
        feed = parse_feed(
            "<rss version='2.0'><channel><title>T</title>"
            "<item><title>post</title><link>https://x.com/a</link>"
            "<pubDate>Mon, 02 Feb 2026 10:00:00 GMT</pubDate></item></channel></rss>")
        self.assertEqual(feed["format"], "rss")
        self.assertEqual(feed["items"][0]["title"], "post")
        atom = parse_feed(
            "<feed xmlns='http://www.w3.org/2005/Atom'><title>A</title>"
            "<entry><title>e</title><link href='https://x.com/b'/>"
            "<updated>2026-02-02T10:00:00Z</updated></entry></feed>")
        self.assertEqual(atom["format"], "atom")
        self.assertEqual(atom["items"][0]["link"], "https://x.com/b")

    def test_autodiscover(self):
        feeds = autodiscover('<link rel="alternate" type="application/rss+xml" href="/feed.xml">')
        self.assertEqual(feeds, ["/feed.xml"])

    def test_fetch_result_record(self):
        result = FetchResult(requested_url="https://x.com/", status=200,
                             body=b"hello",
                             headers={"content-type": "text/html"})
        self.assertTrue(result.ok)
        self.assertEqual(result.content_type(), "text/html")


class TestReporting(unittest.TestCase):
    def test_build_markdown(self):
        stored = {
            "dns": {"_meta": {"tool": "dns", "generated_at": "2026-01-01"},
                    "data": {"nameservers": ["ns1.example.org"],
                             "addresses": ["1.2.3.4"],
                             "sections": {"A": {"records": [
                                 {"name": "example.org", "type": "A", "value": "1.2.3.4",
                                  "ttl": 300}]}}}},
            "whois": {"data": {"domain": "example.org", "registrar": "Reseller LLC"}},
        }
        markdown = build_markdown("example.org", stored)
        self.assertIn("# OSINT report — example.org", markdown)
        self.assertIn("## DNS", markdown)
        self.assertIn("Reseller LLC", markdown)
        self.assertIn("Authorized-use notice", markdown)

    def test_markdown_to_html(self):
        html = markdown_to_html("# T\n\n| a | b |\n|---|---|\n| 1 | 2 |\n")
        self.assertIn("<h1>T</h1>", html)
        self.assertIn("<th>a</th>", html)
        self.assertIn("<td>2</td>", html)

    def test_export_csv(self):
        rows = exporter.records_from({"data": {"emails": [
            {"email": "a@b.c", "source": "https://x/"}]}})
        csv_text = exporter.to_csv(rows)
        self.assertIn("email,source", csv_text)
        self.assertIn("a@b.c", csv_text)

    def test_export_records_detection(self):
        self.assertEqual(exporter.records_from({"data": {"results": [{"x": 1}]}}),
                         [{"x": 1}])
        self.assertEqual(exporter.records_from({}), [])


class TestHtmlExtract(unittest.TestCase):
    def test_extract_page(self):
        parsed = extract_page(
            "<html><head><title>T</title>"
            '<meta name="generator" content="Gen 1.0"></head><body>'
            '<a href="/x">link</a><a href="mailto:a@b.c">mail</a>'
            '<script src="/app.js"></script><img src="/i.png"></body></html>')
        self.assertEqual(parsed["title"], "T")
        self.assertEqual(parsed["generator"], "Gen 1.0")
        self.assertEqual(parsed["mailtos"], ["mailto:a@b.c"])
        self.assertEqual(parsed["scripts"], ["/app.js"])
        self.assertIn("link", parsed["text"])

    def test_html_to_text_strips_scripts(self):
        text = html_to_text("<body><p>visible</p><script>hidden()</script></body>")
        self.assertIn("visible", text)
        self.assertNotIn("hidden()", text)


if __name__ == "__main__":
    unittest.main()
