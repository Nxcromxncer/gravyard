import argparse
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from core.cli import common_flags
from tests.lab_server import start_lab
from webtest import fingerprint, robots_analyzer, security_txt, subdomain_enum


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
        cls.base, _ = start_lab()


class TestFingerprintPure(unittest.TestCase):
    def test_detect_maps_all_signal_classes(self):
        # headers arrive lower-cased from the shared http client
        headers = {"server": "nginx/1.14.0", "x-powered-by": "PHP/7.2.34"}
        cookies = ["PHPSESSID=abc123; Path=/"]
        body = ('<meta name="generator" content="WordPress 6.4.2">'
                '<div id="wp-content">x</div><script src="/wp-includes/a.js"></script>')
        result = fingerprint.detect(headers, cookies, body)
        techs = result["technologies"]
        self.assertIn("WordPress", techs)
        self.assertIn("PHP", techs)
        self.assertIn("nginx 1.14.0", techs)
        self.assertIn("PHP/7.2.34", result["exposed_versions"])
        sources = {f["found_in"] for f in result["findings"]}
        self.assertIn("Server header", sources)
        self.assertIn("session cookie name", sources)
        self.assertIn("HTML <meta name=generator>", sources)

    def test_detect_clean_page(self):
        result = fingerprint.detect({}, [], "<html><body>plain</body></html>")
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["technologies"], [])


class TestFingerprintLive(LabMixin, unittest.TestCase):
    def test_live_wordpress_page(self):
        rc, record = run_json(fingerprint, ["--url", f"{self.base}/"])
        self.assertEqual(rc, 0)
        self.assertIn("WordPress", record["technologies"])
        self.assertIn("PHP", record["technologies"])
        self.assertIn("nginx 1.14.0", record["technologies"])
        self.assertIn("nginx/1.14.0", record["exposed_versions"])

    def test_unreachable_fails_cleanly(self):
        with self.assertRaises(SystemExit):
            fingerprint.main(["--url", "http://127.0.0.1:1/"])


class TestSecurityTxt(unittest.TestCase):
    def test_parse_fields(self):
        fields = security_txt.parse_security_txt(
            "# comment\nContact: mailto:a@x.y\nContact: https://x.y/report\n"
            "Expires: 2099-01-01T00:00:00Z\nInvalid line without colon\n")
        self.assertEqual(fields["contact"], ["mailto:a@x.y", "https://x.y/report"])
        self.assertEqual(fields["expires"], ["2099-01-01T00:00:00Z"])
        self.assertNotIn("invalid", fields)

    def test_analyze_flags(self):
        no_contact = security_txt.analyze({"expires": ["2099-01-01T00:00:00Z"]})
        self.assertTrue(any("Contact" in f for f in no_contact))
        expired = security_txt.analyze({"contact": ["mailto:a@x.y"],
                                        "expires": ["2020-01-01T00:00:00Z"]})
        self.assertTrue(any("past" in f for f in expired))
        far_future = security_txt.analyze({"contact": ["mailto:a@x.y"],
                                           "expires": ["2099-01-01T00:00:00Z"]})
        self.assertTrue(any("year out" in f for f in far_future))
        good = security_txt.analyze({"contact": ["mailto:a@x.y"],
                                     "expires": ["2099-01-01T00:00:00Z"]})
        # expires > 1 year IS flagged; valid presence is not
        self.assertFalse(any("nowhere" in f for f in good))

    def test_bad_expires_flagged(self):
        flags = security_txt.analyze({"contact": ["mailto:a@x.y"], "expires": ["not-a-date"]})
        self.assertTrue(any("not a valid timestamp" in f for f in flags))


class TestSecurityTxtLive(LabMixin, unittest.TestCase):
    def test_found_and_parsed(self):
        rc, record = run_json(security_txt, ["--url", self.base])
        self.assertEqual(rc, 0)
        self.assertTrue(record["found"])
        self.assertEqual(record["path"], "/.well-known/security.txt")
        self.assertEqual(record["fields"]["contact"], ["mailto:security@lab.local"])
        self.assertFalse(any("past" in f for f in record["flags"]))

    def test_missing_reports_not_found(self):
        # a reachable base without security.txt -> found: False, exit 0
        rc, record = run_json(security_txt, ["--url", f"{self.base}/missing"])
        self.assertEqual(rc, 0)
        self.assertFalse(record["found"])

    def test_unreachable_fails_cleanly(self):
        with self.assertRaises(SystemExit):
            security_txt.main(["--url", "http://127.0.0.1:1"])


class TestRobots(unittest.TestCase):
    def test_parse_groups_and_directives(self):
        parsed = robots_analyzer.parse_robots(ROBOTS_TXT_SOURCE)
        self.assertEqual(len(parsed["groups"]), 1)
        group = parsed["groups"][0]
        self.assertIn("/admin", group["disallow"])
        self.assertEqual(parsed["other"][0]["value"], "http://localhost/sitemap.xml")

    def test_interesting_paths_flagged(self):
        parsed = robots_analyzer.parse_robots(ROBOTS_TXT_SOURCE)
        paths = {p["path"] for p in robots_analyzer.interesting_paths(parsed)}
        self.assertIn("/admin", paths)
        self.assertIn("/backup.zip", paths)
        self.assertIn("/wp-admin/", paths)
        self.assertNotIn("/", paths)

    def test_blanket_detection(self):
        parsed = robots_analyzer.parse_robots("User-agent: *\nDisallow: /\n")
        self.assertTrue(any(g["disallow"] == ["/"] and "*" in g["agents"] for g in parsed["groups"]))


ROBOTS_TXT_SOURCE = ("User-agent: *\nDisallow: /admin\nDisallow: /backup.zip\n"
                     "Disallow: /wp-admin/\nAllow: /\n"
                     "Sitemap: http://localhost/sitemap.xml\n")


class TestRobotsLive(LabMixin, unittest.TestCase):
    def test_live_found(self):
        args = make_args(robots_analyzer, ["--url", self.base])
        buf, err = io.StringIO(), io.StringIO()
        with redirect_stdout(buf), redirect_stderr(err):
            rc = robots_analyzer.run(args)
        self.assertEqual(rc, 0)
        output = buf.getvalue()
        self.assertIn("interesting_paths", output)
        self.assertIn("/admin", output)
        self.assertIn("/backup.zip", output)


class TestSubdomainEnum(unittest.TestCase):
    CANNED_CT = json.dumps([
        {"name_value": "www.example.com\nexample.com"},
        {"name_value": "*.dev.example.com"},
        {"name_value": "unrelated.other-domain.com"},
        {"name_value": "api.example.com"},
    ])

    def test_ct_parser_filters_to_scope(self):
        names = subdomain_enum.parse_ct_json(self.CANNED_CT, "example.com")
        self.assertEqual(names, {"www.example.com", "example.com",
                                 "dev.example.com", "api.example.com"})

    def test_wildcard_stripped(self):
        names = subdomain_enum.parse_ct_json('[{"name_value": "*.example.com"}]', "example.com")
        self.assertEqual(names, {"example.com"})

    def test_dns_resolution_offline(self):
        resolved = subdomain_enum.resolve("localhost")
        self.assertIsNotNone(resolved)
        self.assertTrue(resolved)

    def test_resolve_many_skips_unresolvable(self):
        results = subdomain_enum.resolve_many(["localhost", "no-such-host-gravyard.invalid"])
        self.assertIn("localhost", results)
        self.assertNotIn("no-such-host-gravyard.invalid", results)

    def test_domain_validation(self):
        with self.assertRaises(SystemExit):
            subdomain_enum.main(["--domain", "http://x.com/path"])

    def test_wildcard_probe_helper(self):
        # the helper must run without error; result depends on DNS availability
        result = subdomain_enum._detect_wildcard("no-such-domain-gravyard.invalid")
        self.assertIsInstance(result, bool)


if __name__ == "__main__":
    unittest.main()
