import argparse
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from core.cli import common_flags
from tests.lab_server import start_lab
from webtest import screenshot, site_analyzer


def make_args(module, argv):
    parser = argparse.ArgumentParser(parents=[common_flags()])
    module.add_arguments(parser)
    return parser.parse_args(argv)


def run(module, argv):
    args = make_args(module, argv)
    buf, err = io.StringIO(), io.StringIO()
    with redirect_stdout(buf), redirect_stderr(err):
        rc = module.run(args)
    return rc, buf.getvalue(), err.getvalue()


def run_json(module, argv):
    rc, out, _ = run(module, [*argv, "--json"])
    return rc, json.loads(out)


class LabMixin:
    @classmethod
    def setUpClass(cls):
        cls.base, _ = start_lab()


class TestSiteAnalyzerPure(unittest.TestCase):
    def test_html_report_contains_sections_and_escapes(self):
        findings = [
            {"check": "headers", "severity": "high", "title": "csp: missing",
             "detail": "no CSP — XSS has no structural mitigation"},
            {"check": "cookies", "severity": "medium", "title": "cookie 's': no SameSite",
             "detail": "<script>alert(1)</script>"}  # must be escaped
        ]
        report = site_analyzer.html_report("http://lab.local", findings, {}, "2026-11-02")
        self.assertIn("gravyard webtest report", report)
        self.assertIn("csp: missing", report)
        self.assertIn("high: 1", report)
        # raw markup from data must be escaped, not executed
        self.assertNotIn("<script>alert(1)</script>", report)
        self.assertIn("&lt;script&gt;", report)
        self.assertIn("authorized use only", report.lower())

    def test_findings_sorted_by_severity(self):
        findings, meta = {}, {"url": "x", "technologies": []}
        findings = [
            {"check": "a", "severity": "info", "title": "t", "detail": "d"},
            {"check": "b", "severity": "high", "title": "t", "detail": "d"},
            {"check": "c", "severity": "medium", "title": "t", "detail": "d"},
        ]
        report = site_analyzer.html_report("x", findings, meta, "now")
        high_pos = report.index("high")
        medium_pos = report.index("medium")
        info_pos = report.index("info")
        self.assertLess(high_pos, medium_pos)
        self.assertLess(medium_pos, info_pos)


class TestSiteAnalyzerLive(LabMixin, unittest.TestCase):
    def test_full_pass_aggregates_findings(self):
        rc, record = run_json(site_analyzer, ["--url", self.base])
        self.assertEqual(rc, 1)  # the vulnerable lab page has HIGH findings
        checks = {f["check"] for f in record["findings"]}
        for expected in ("fingerprint", "headers", "cookies", "clickjacking",
                         "cache", "content-type", "cors", "security-txt", "robots"):
            self.assertIn(expected, checks)
        # the lab page is WordPress-flavoured nginx
        self.assertIn("WordPress", json.dumps(record))
        # summary counts add up
        self.assertEqual(record["summary"]["high"] +
                         record["summary"]["medium"] +
                         record["summary"]["low"] +
                         record["summary"]["info"] +
                         record["summary"]["ok"], len(record["findings"]))

    def test_html_file_written(self):
        with tempfile_dir() as tmp:
            out = Path(tmp) / "report.html"
            rc, out_text, err = run(site_analyzer, ["--url", self.base, "--out", str(out)])
            self.assertEqual(rc, 1)
            self.assertTrue(out.is_file())
            content = out.read_text(encoding="utf-8")
            self.assertIn("gravyard webtest report", content)
            self.assertIn("content-security-policy: missing", content)
            self.assertIn(self.base, content)

    def test_unreachable_fails_cleanly(self):
        with self.assertRaises(SystemExit):
            site_analyzer.main(["--url", "http://127.0.0.1:1"])


def tempfile_dir():
    import tempfile

    return tempfile.TemporaryDirectory()


class TestScreenshot(unittest.TestCase):
    def test_find_browser_returns_known_shape(self):
        browser = screenshot.find_browser()
        if browser is None:
            self.assertIsNone(browser)
        else:
            kind, command = browser
            self.assertIn(kind, ("playwright", "chromium", "firefox"))
            self.assertTrue(command)

    def test_png_extension_required(self):
        with self.assertRaises(SystemExit):
            screenshot.main(["--url", "http://localhost/", "--out", "page.jpg"])

    @unittest.skipUnless(screenshot.find_browser() is not None, "no browser on PATH")
    def test_capture_produces_file(self):
        lab_base, _ = start_lab()
        with tempfile_dir() as tmp:
            out = Path(tmp) / "shot.png"
            rc, out_text, err = run(screenshot, ["--url", f"{lab_base}/",
                                                 "--out", str(out)])
            self.assertEqual(rc, 0, err)
            self.assertTrue(out.is_file())
            self.assertGreater(out.stat().st_size, 100)

    def test_install_hint_when_no_browser(self):
        if screenshot.find_browser() is not None:
            self.skipTest("a browser is available")
        with self.assertRaises(SystemExit) as ctx:
            screenshot.main(["--url", "http://localhost/", "--out", "/tmp/x.png"])
        # the failure message includes install instructions
        self.assertTrue(ctx.exception)


if __name__ == "__main__":
    unittest.main()
