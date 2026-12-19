"""Live tests for the gravyard crawler against the local lab site.

Everything runs against tests/crawler_lab.py on 127.0.0.1 — no external
network. Crawler tools refuse private targets by default (SSRF guard), so
these tests pass --allow-private / allow_private=True explicitly.
"""

import argparse
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from core.cli import common_flags
from crawler.analysis.change_monitor import check_url
from crawler.core.request_manager import RequestManager
from crawler.engine import bfs, crawler, dfs
from crawler.extraction import email_harvester, social_harvester
from tests.crawler_lab import MIN_PDF, start_lab


def make_args(module, argv):
    parser = argparse.ArgumentParser(parents=[common_flags()])
    module.add_arguments(parser)
    return parser.parse_args(argv)


def run_json(module, argv):
    args = make_args(module, [*argv, "--json"])
    buf = io.StringIO()
    with redirect_stdout(buf), redirect_stderr(io.StringIO()):
        rc = module.run(args)
    return rc, json.loads(buf.getvalue())


class LabMixin:
    @classmethod
    def setUpClass(cls):
        cls.base, cls.server = start_lab()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()


class TestCrawlEngine(LabMixin, unittest.TestCase):
    def test_bfs_crawl_extracts_everything(self):
        results = bfs.crawl_bfs(self.base, max_depth=2, max_pages=15,
                                allow_private=True)
        urls = [p["url"] for p in results["pages"]]
        self.assertIn(f"{self.base}/", urls)
        self.assertIn(f"{self.base}/about", urls)
        # scripts are recorded as references, not fetched as pages
        self.assertNotIn(f"{self.base}/app.js", urls)
        self.assertIn(f"{self.base}/app.js", results["js_files"])
        self.assertIn(f"{self.base}/app.js",
                      [a["url"] for a in results["assets"]["scripts"]])
        # robots disallowed → skipped, never fetched
        self.assertFalse(any("/private" in u for u in urls))
        self.assertTrue(any("robots" in s["reason"]
                            for s in results["skipped"] if "reason" in s))
        # out-of-scope external link → skipped
        self.assertTrue(any(s["url"].startswith("https://external.example")
                            for s in results["skipped"]))
        emails = {e["email"] for e in results["emails"]}
        self.assertIn("info@lab.test", emails)      # mailto
        self.assertIn("team@lab.test", emails)      # obfuscated text
        handles = {(s["platform"], s["handle"]) for s in results["social_handles"]}
        self.assertIn(("github", "lab-admin"), handles)
        self.assertNotIn(("github", "features"), handles)  # reserved path
        self.assertIn(f"{self.base}/app.js", results["js_files"])
        self.assertIn("q", results["params"])
        self.assertTrue(results["robots"]["found"])

    def test_dfs_crawl(self):
        results = dfs.crawl_dfs(self.base, max_depth=2, max_pages=6,
                                allow_private=True)
        self.assertTrue(results["pages"])
        self.assertEqual(results["mode"], "dfs")

    def test_redirect_followed_in_scope(self):
        results = bfs.crawl_bfs(self.base, max_depth=2, max_pages=15,
                                allow_private=True)
        redirect_page = next(p for p in results["pages"]
                             if p["url"] == f"{self.base}/redirect")
        self.assertEqual(redirect_page["final_url"], f"{self.base}/final")
        self.assertTrue(redirect_page["redirects"])

    def test_private_guard_blocks_cli(self):
        with self.assertRaises(SystemExit):
            crawler.main([self.base])  # no --allow-private → refused

    def test_scope_block_on_out_of_scope_redirect(self):
        # /go-external redirects to https://external.example — must be refused
        from crawler.core.scope_manager import ScopeManager
        rm = RequestManager(delay=0.0)
        rm.scope = ScopeManager([self.base], allow_private=True, allow_offline=True)
        response = rm.get(f"{self.base}/go-external")
        self.assertIn("scope", (response.error or ""))


class TestCrawlCommands(LabMixin, unittest.TestCase):
    def test_emails_command(self):
        rc, record = run_json(email_harvester,
                              [self.base, "--allow-private", "--max-pages", "6"])
        self.assertEqual(rc, 0)
        emails = {e["email"] for e in record["emails"]}
        self.assertIn("support@lab.test", emails)
        self.assertIn("hello@lab.test", emails)
        self.assertEqual(record["count"], len(record["emails"]))

    def test_social_command(self):
        rc, record = run_json(social_harvester,
                              [self.base, "--allow-private", "--max-pages", "6"])
        self.assertEqual(rc, 0)
        platforms = {s["platform"] for s in record["handles"]}
        self.assertTrue({"github", "x", "linkedin"} <= platforms)

    def test_metadata_command(self):
        try:
            from PIL import Image
        except ModuleNotFoundError:
            self.skipTest("Pillow not installed")
        from crawler.extraction import metadata_extractor
        with tempfile.TemporaryDirectory() as tmp:
            image = Image.new("RGB", (4, 4))
            exif = image.getexif()
            exif[0x010F] = "TestCam Co"       # Make
            exif[0x0110] = "ModelX"           # Model
            path = Path(tmp) / "photo.jpg"
            image.save(path, exif=exif)
            rc, record = run_json(metadata_extractor, [tmp, "--no-save"])
            self.assertEqual(rc, 0)
            row = record["records"][0]
            self.assertEqual(row["kind"], "image")
            self.assertEqual(row["metadata"]["Make"], "TestCam Co")
            self.assertIn("Make", row["privacy_interesting"])

    def test_docs_and_doc_text(self):
        from crawler.extraction import document_collector, document_extractor
        rc, record = run_json(document_collector,
                              [self.base, "--allow-private", "--max-pages", "6"])
        self.assertEqual(rc, 0)
        self.assertIn(f"{self.base}/report.pdf",
                      [d["url"] for d in record["documents"]])
        with tempfile.TemporaryDirectory() as tmp:
            pdf_path = Path(tmp) / "report.pdf"
            pdf_path.write_bytes(MIN_PDF)
            rc, record = run_json(document_extractor, [str(pdf_path), "--no-save"])
            self.assertEqual(rc, 0)
            self.assertEqual(record["properties"].get("Author"), "Alice Author")

    def test_tech_params_resources_commands(self):
        from crawler.analysis import parameter_analyzer, resource_mapper, technology_intel
        rc, record = run_json(technology_intel, [self.base, "--allow-private"])
        self.assertEqual(rc, 0)
        self.assertIn("GravySite", record["generator_meta"])
        rc, record = run_json(parameter_analyzer,
                              [f"{self.base}/page?q=hello&lang=en",
                               "--allow-private", "--depth", "0"])
        self.assertEqual(rc, 0)
        names = {p["parameter"] for p in record["parameters"]}
        self.assertEqual(names, {"q", "lang"})
        rc, record = run_json(resource_mapper, [self.base, "--allow-private"])
        self.assertEqual(rc, 0)
        self.assertIn("cdn.thirdparty.example",
                      [e["origin"] for e in record["origins"]])

    def test_endpoints_and_js(self):
        from crawler.extraction import endpoint_collector, js_analyzer
        rc, record = run_json(endpoint_collector, [self.base, "--allow-private"])
        self.assertEqual(rc, 0)
        endpoints = [e["endpoint"] for e in record["endpoints"]]
        self.assertTrue(any("/api/v1/users" in e for e in endpoints))
        rc, record = run_json(js_analyzer, [self.base, "--allow-private"])
        self.assertEqual(rc, 0)
        routes = set()
        secrets = 0
        for entry in record["files"]:
            routes.update(entry.get("analysis", {}).get("routes", []))
            secrets += len(entry.get("analysis", {}).get("potential_secrets", []))
        self.assertIn("/internal/admin/panel", routes)
        self.assertEqual(secrets, 1)
        preview = record["files"][0]["analysis"]["potential_secrets"][0]["value_preview"]
        self.assertTrue(preview.endswith("…"))  # redacted

    def test_sitemap_command(self):
        from crawler.engine import sitemap
        rc, record = run_json(sitemap, [self.base])
        self.assertEqual(rc, 0)
        self.assertEqual(record["url_count"], 4)
        self.assertIn(f"{self.base}/report.pdf", [u["url"] for u in record["urls"]])

    def test_change_monitor(self):
        rm = RequestManager(delay=0.0)
        baseline: dict = {}
        first = check_url(f"{self.base}/tick", rm, baseline, update=True)
        self.assertEqual(first["status"], "baseline")
        second = check_url(f"{self.base}/tick", rm, baseline, update=True)
        self.assertEqual(second["status"], "changed")
        self.assertEqual(second["lines_added"], 1)
        self.assertEqual(second["lines_removed"], 1)
        self.assertIn("version 2", "\n".join(second["diff"]))
        rm.close()

    def test_recon_offline_steps(self):
        from crawler.reporting import aggregator
        with tempfile.TemporaryDirectory() as tmp:
            rc, record = run_json(aggregator, [self.base.split("//")[1],
                                               "--only", "crawl,report",
                                               "--allow-private", "--out-dir", tmp,
                                               "--max-pages", "6"])
            self.assertEqual(rc, 0)
            report = Path(record["output_dir"]) / "report.md"
            self.assertTrue(report.exists())
            self.assertIn("OSINT report", report.read_text())

    def test_report_and_export(self):
        from crawler.reporting import export as exporter
        from crawler.reporting import osint_report
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                run_json(osint_report, ["--target", "missing.example",
                                        "--out-dir", tmp])
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "emails.json"
            src.write_text(json.dumps({"data": {"emails": [
                {"email": "a@lab.test", "source": f"{self.base}/contact"}]}}))
            args = make_args(exporter, [str(src), "--format", "csv"])
            buf = io.StringIO()
            with redirect_stdout(buf), redirect_stderr(io.StringIO()):
                rc = exporter.run(args)
            self.assertEqual(rc, 0)
            self.assertIn("a@lab.test", buf.getvalue())

    def test_scope_flag_via_cli(self):
        # the crawl CLI saves into the default store; keep it in a temp dir
        with tempfile.TemporaryDirectory() as tmp:
            rc = crawler.main([self.base, "--allow-private", "--depth", "0",
                               "--max-pages", "3", "--out-dir", tmp, "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(any(Path(tmp).rglob("crawl.json")))


if __name__ == "__main__":
    unittest.main()
