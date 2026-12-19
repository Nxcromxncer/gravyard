import argparse
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from core.cli import common_flags
from tests.lab_server import start_lab
from webtest import cache_analyzer, clickjacking_tester, cookie_analyzer, \
    content_type_analyzer, cors_tester, header_auditor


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


class TestHeaderAuditor(LabMixin, unittest.TestCase):
    def test_vulnerable_page_scores_high(self):
        rc, out, _ = run(header_auditor, ["--url", f"{self.base}/"])
        self.assertEqual(rc, 1)
        self.assertIn("content-security-policy", out)
        self.assertIn("missing", out)

    def test_hardened_page_passes(self):
        rc, out, err = run(header_auditor, ["--url", f"{self.base}/hardened"])
        self.assertEqual(rc, 0)
        self.assertIn("no high-severity", err)  # success lines go to stderr

    def test_info_leak_detection(self):
        rc, record = run_json(header_auditor, ["--url", f"{self.base}/leaky"])
        details = " ".join(f["detail"] for f in record["findings"])
        self.assertIn("PHP/7.2.34", details)

    def test_audit_pure_logic(self):
        rows = header_auditor.audit({}, [], is_https=True)
        severities = {r["header"]: r["severity"] for r in rows}
        self.assertEqual(severities["content-security-policy"], "high")
        self.assertEqual(severities["strict-transport-security"], "high")
        # HSTS not applicable over plain HTTP
        rows_http = header_auditor.audit({}, [], is_https=False)
        hsts = next(r for r in rows_http if r["header"] == "strict-transport-security")
        self.assertEqual(hsts["severity"], "info")

    def test_credentials_and_acao_is_high(self):
        rows = header_auditor.audit(
            {"access-control-allow-origin": "https://evil.example",
             "access-control-allow-credentials": "true"}, [], is_https=True)
        self.assertIn("high", {r["severity"] for r in rows})


class TestCookieAnalyzer(LabMixin, unittest.TestCase):
    def test_vulnerable_cookie_flagged(self):
        rc, out, _ = run(cookie_analyzer, ["--url", f"{self.base}/"])
        self.assertEqual(rc, 1)
        self.assertIn("missing Secure", out)
        self.assertIn("PHPSESSID", out)

    def test_hardened_cookie_passes(self):
        rc, out, _ = run(cookie_analyzer, ["--url", f"{self.base}/hardened"])
        self.assertEqual(rc, 0)

    def test_parse_set_cookie(self):
        cookie = cookie_analyzer.parse_set_cookie("SID=31d4; Domain=.x.com; Path=/; Secure; HttpOnly")
        self.assertEqual(cookie["name"], "SID")
        self.assertEqual(cookie["attrs"]["domain"], ".x.com")
        self.assertTrue(cookie["attrs"]["secure"])
        self.assertTrue(cookie["attrs"]["httponly"])

    def test_analyze_cookie_issues(self):
        # bare session cookie
        issues = cookie_analyzer.analyze_cookie(
            cookie_analyzer.parse_set_cookie("PHPSESSID=abc; Path=/"), "host.local")
        severities = {s for s, _ in issues}
        self.assertIn("high", severities)   # no Secure
        self.assertIn("medium", severities) # no HttpOnly, no SameSite

        # SameSite=None without Secure
        issues = cookie_analyzer.analyze_cookie(
            cookie_analyzer.parse_set_cookie("a=1; SameSite=None"), "host.local")
        self.assertTrue(any("browsers reject" in t for _, t in issues))

        # __Host- prefix violations
        issues = cookie_analyzer.analyze_cookie(
            cookie_analyzer.parse_set_cookie("__Host-a=1; Domain=host.local; Path=/x"), "host.local")
        text = " ".join(t for _, t in issues)
        self.assertIn("forbids a Domain", text)
        self.assertIn("requires Path=/", text)
        self.assertIn("requires Secure", text)

        # correct __Host- cookie: no issues beyond informational
        issues = cookie_analyzer.analyze_cookie(
            cookie_analyzer.parse_set_cookie(
                "__Host-a=1; Secure; Path=/; HttpOnly; SameSite=Strict"), "host.local")
        self.assertEqual([i for i in issues if i[0] != "info"], [])

        # Domain mismatch
        issues = cookie_analyzer.analyze_cookie(
            cookie_analyzer.parse_set_cookie("a=1; Domain=other.com"), "host.local")
        self.assertTrue(any("does not match host" in t for _, t in issues))


class TestCors(LabMixin, unittest.TestCase):
    def test_reflection_with_credentials_is_high(self):
        rc, out, _ = run(cors_tester, ["--url", f"{self.base}/leaky"])
        self.assertEqual(rc, 1)
        self.assertIn("WITH credentials", out)

    def test_no_cors_policy_passes(self):
        rc, out, _ = run(cors_tester, ["--url", f"{self.base}/hardened"])
        self.assertEqual(rc, 0)

    def test_judge_logic(self):
        self.assertEqual(cors_tester.judge("", "", "x")[1], "ok")
        self.assertEqual(cors_tester.judge("*", "true", "x")[1], "medium")
        self.assertEqual(cors_tester.judge("*", "", "x")[1], "info")
        self.assertEqual(cors_tester.judge("https://evil.example", "true",
                                           "https://evil.example")[1], "high")
        self.assertEqual(cors_tester.judge("https://evil.example", "",
                                           "https://evil.example")[1], "medium")
        self.assertEqual(cors_tester.judge("https://trusted.example", "", "x")[1], "ok")


class TestClickjacking(LabMixin, unittest.TestCase):
    def test_frameable_page_flagged(self):
        rc, out, _ = run(clickjacking_tester, ["--url", f"{self.base}/frameable"
                                               if "/frameable" in "" else f"{self.base}/missing"])
        # /missing returns 404 with no XFO — still frameable by headers
        self.assertEqual(rc, 1)

    def test_hardened_page_protected(self):
        rc, out, _ = run(clickjacking_tester, ["--url", f"{self.base}/hardened"])
        self.assertEqual(rc, 0)
        self.assertIn("protected", out)

    def test_poc_file_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            poc = Path(tmp) / "poc.html"
            run(clickjacking_tester, ["--url", f"{self.base}/", "--poc", str(poc)])
            content = poc.read_text()
            self.assertIn("<iframe", content)
            self.assertIn(self.base, content)

    def test_judge_logic(self):
        self.assertEqual(clickjacking_tester.judge("DENY", "")[0], "protected")
        self.assertEqual(clickjacking_tester.judge("", "frame-ancestors 'self'")[0], "protected")
        self.assertEqual(clickjacking_tester.judge("ALLOW-FROM x", "")[0], "partial")
        self.assertEqual(clickjacking_tester.judge("", "frame-ancestors *")[0], "partial")
        self.assertEqual(clickjacking_tester.judge("", "")[0], "embeddable")
        self.assertEqual(clickjacking_tester.judge("", "")[1], "high")


class TestCache(LabMixin, unittest.TestCase):
    def test_cacheable_with_credentials_is_high(self):
        rc, out, _ = run(cache_analyzer, ["--url", f"{self.base}/leaky"])
        self.assertEqual(rc, 1)
        self.assertIn("cacheable WITH credentials", out)

    def test_no_store_passes(self):
        rc, out, _ = run(cache_analyzer, ["--url", f"{self.base}/hardened"])
        self.assertEqual(rc, 0)

    def test_judge_logic(self):
        self.assertEqual(cache_analyzer.judge({"cache-control": "no-store"}, True)[0],
                         "not cacheable")
        self.assertEqual(cache_analyzer.judge({"cache-control": "private"}, True)[0],
                         "not cacheable")
        self.assertEqual(cache_analyzer.judge({"cache-control": "public, max-age=300"}, True)[1],
                         "high")
        # validator present softens to medium
        self.assertEqual(cache_analyzer.judge(
            {"cache-control": "public", "etag": "abc"}, True)[1], "medium")
        # public content, no credentials
        self.assertEqual(cache_analyzer.judge({"cache-control": "public"}, False)[1], "info")

    def test_cdn_hint_notes(self):
        verdict, severity, notes = cache_analyzer.judge(
            {"cache-control": "public", "x-cache": "HIT"}, False)
        self.assertTrue(any("x-cache: HIT" in n for n in notes))


class TestContentType(LabMixin, unittest.TestCase):
    def test_mime_mismatch_flagged(self):
        rc, out, _ = run(content_type_analyzer, ["--url", f"{self.base}/mime-trick"])
        self.assertEqual(rc, 1)
        self.assertIn("text/html", out)
        self.assertIn("image/png", out)

    def test_matching_type_passes(self):
        rc, out, _ = run(content_type_analyzer, ["--url", f"{self.base}/api"])
        self.assertEqual(rc, 0)

    def test_sniff_magic_bytes(self):
        cases = {
            b"%PDF-1.4": "application/pdf",
            b"PK\x03\x04rest": "application/zip",
            b"\x89PNG\r\n": "image/png",
            b"GIF89a": "image/gif",
            b"<!doctype html><html>": "text/html",
            b'{"key": "value"}': "application/json",
            b"plain text here": "text/plain",
        }
        for body, expected in cases.items():
            self.assertEqual(content_type_analyzer.sniff(body), expected, body[:12])

    def test_related_type_tolerance(self):
        # text/plain body on a text/html endpoint is not a mismatch
        self.assertTrue(content_type_analyzer._related("text/html", "text/plain"))
        self.assertFalse(content_type_analyzer._related("text/html", "image/png"))


if __name__ == "__main__":
    unittest.main()
