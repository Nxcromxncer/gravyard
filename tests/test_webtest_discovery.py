import argparse
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from core.cli import common_flags
from tests.lab_server import start_lab
from webtest import dir_bruteforcer, open_redirect, path_traversal, vuln_mapper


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


class TestDirbrute(unittest.TestCase):
    def test_build_candidates_with_extensions(self):
        candidates = dir_bruteforcer.build_candidates(["admin", "backup"], ["php", "bak"])
        self.assertEqual(candidates[:2], ["admin", "backup"])
        self.assertIn("admin.php", candidates)
        self.assertIn("backup.bak", candidates)
        self.assertEqual(len(candidates), len(set(candidates)))

    def test_classify_soft404(self):
        baseline = (404, 100)
        self.assertEqual(dir_bruteforcer.classify(200, 500, baseline), "found")
        self.assertEqual(dir_bruteforcer.classify(403, 900, baseline), "found")
        self.assertEqual(dir_bruteforcer.classify(404, 100, baseline), "soft-404")
        self.assertEqual(dir_bruteforcer.classify(404, 105, baseline), "soft-404")
        self.assertEqual(dir_bruteforcer.classify(404, 999, baseline), "skipped")

    def test_classify_wildcard_200(self):
        # server returns 200 for everything: matching signature is filtered
        baseline = (200, 512)
        self.assertEqual(dir_bruteforcer.classify(200, 512, baseline), "soft-404")
        self.assertEqual(dir_bruteforcer.classify(200, 2048, baseline), "found")


class TestDirbruteLive(LabMixin, unittest.TestCase):
    def test_finds_admin_and_backup(self):
        wl = tempfile_wordlist(["admin", "backup.zip", "no-such-path-xyz"])
        self.addCleanup(wl.unlink)
        rc, record = run_json(dir_bruteforcer, ["--url", self.base, "--wordlist", str(wl)])
        self.assertEqual(rc, 0)
        paths = {row["path"] for row in record["results"] if row["verdict"] == "found"}
        self.assertIn("/admin", paths)
        self.assertIn("/backup.zip", paths)
        self.assertNotIn("/no-such-path-xyz", paths)
        self.assertEqual(record["soft-404"], 1)  # no-such-path-xyz matches the 404 baseline

    def test_extensions_probe(self):
        wl = tempfile_wordlist(["wp-config"])
        self.addCleanup(wl.unlink)
        rc, record = run_json(dir_bruteforcer, ["--url", self.base, "--wordlist", str(wl),
                                                "--extensions", "bak"])
        self.assertEqual(rc, 0)
        # neither /wp-config nor /wp-config.bak exists on the lab -> nothing found
        self.assertEqual(record["found"], 0)

    def test_unreachable_fails(self):
        with self.assertRaises(SystemExit):
            dir_bruteforcer.main(["--url", "http://127.0.0.1:1"])


def tempfile_wordlist(words):
    import tempfile

    tmp = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    tmp.write("\n".join(words))
    tmp.close()
    return Path(tmp.name)


class TestOpenRedirect(unittest.TestCase):
    def test_is_canary_redirect(self):
        canary = "gravyard-canary.invalid"
        self.assertTrue(open_redirect.is_canary_redirect(
            "https://gravyard-canary.invalid/pwn", canary))
        self.assertTrue(open_redirect.is_canary_redirect(
            "//gravyard-canary.invalid/pwn", canary))
        self.assertTrue(open_redirect.is_canary_redirect(
            "%2F%2Fgravyard-canary.invalid%2Fpwn", canary))
        self.assertTrue(open_redirect.is_canary_redirect(
            "/\\gravyard-canary.invalid/pwn", canary))
        self.assertFalse(open_redirect.is_canary_redirect("/hardened", canary))
        self.assertFalse(open_redirect.is_canary_redirect("", canary))

    def test_client_side_sinks(self):
        body = ('<meta http-equiv="refresh" content="0; url=https://gravyard-canary.invalid/x">'
                '<script>location.replace("//gravyard-canary.invalid/y")</script>')
        self.assertEqual(sorted(open_redirect.client_side_redirects(body, "gravyard-canary.invalid")),
                         ["javascript", "meta-refresh"])
        self.assertEqual(open_redirect.client_side_redirects("<p>clean</p>", "gravyard-canary.invalid"), [])

    def test_payload_ladder_shapes(self):
        ladder = open_redirect.payload_ladder("canary.invalid")
        names = [name for name, _ in ladder]
        self.assertIn("protocol-relative", names)
        self.assertIn("double-encoded", names)
        self.assertTrue(all("canary.invalid" in raw for _, raw in ladder))


class TestOpenRedirectLive(LabMixin, unittest.TestCase):
    def test_open_redirect_confirmed(self):
        rc, record = run_json(open_redirect, ["--url", f"{self.base}/open",
                                              "--canary", "gravyard-canary.invalid"])
        self.assertEqual(rc, 1)
        self.assertEqual(record["findings"][0]["param"], "url")
        self.assertEqual(record["findings"][0]["via"], "Location header")
        self.assertIn("gravyard-canary.invalid", record["findings"][0]["redirects_to"])

    def test_internal_redirect_not_flagged(self):
        rc, record = run_json(open_redirect, ["--url", f"{self.base}/safego",
                                              "--canary", "gravyard-canary.invalid"])
        self.assertEqual(rc, 0)
        self.assertEqual(record["findings"], [])

    def test_meta_refresh_detected(self):
        rc, record = run_json(open_redirect, ["--url", f"{self.base}/meta",
                                              "--canary", "gravyard-canary.invalid"])
        self.assertEqual(rc, 1)
        via = {row["via"] for row in record["findings"]}
        self.assertTrue(any("meta-refresh" in v for v in via))


class TestPathTraversal(unittest.TestCase):
    def test_classify_confirmed(self):
        verdict, evidence = path_traversal.classify(
            "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1\n", "root:x:0:0")
        self.assertEqual(verdict, "confirmed")
        self.assertTrue(evidence.startswith("root:x:0:0"))

    def test_classify_indicator(self):
        verdict, evidence = path_traversal.classify(
            "Warning: failed to open stream: No such file or directory in index.php", "root:x:0:0")
        self.assertEqual(verdict, "indicator")
        self.assertIn("failed to open stream", evidence)

    def test_classify_clean(self):
        verdict, _ = path_traversal.classify("<html>normal page</html>", "root:x:0:0")
        self.assertEqual(verdict, "none")

    def test_payload_ladders(self):
        names = [name for name, _ in path_traversal.linux_payloads()]
        self.assertIn("double-encoded", names)
        self.assertIn("absolute", names)
        # every linux payload targets passwd (encoded forms may spell it %2fpasswd)
        self.assertTrue(all("passwd" in raw.lower() for _, raw in path_traversal.linux_payloads()))
        self.assertTrue(all("win.ini" in raw for _, raw in path_traversal.windows_payloads()))


class TestPathTraversalLive(LabMixin, unittest.TestCase):
    def test_filtered_payload_confirmed_on_lab(self):
        # the lab strips one "../" pass: the filtered-once payload breaks through
        rc, record = run_json(path_traversal, ["--url", f"{self.base}/download",
                                               "--param", "file"])
        self.assertEqual(rc, 1)
        confirmed = [row for row in record["findings"] if row["verdict"] == "confirmed"]
        self.assertTrue(confirmed)
        payloads = {row["payload"] for row in confirmed}
        self.assertIn("filtered-once", payloads)

    def test_error_page_only_gives_indicator(self):
        # the static error page answers every ladder payload -> all 6 requests
        # are indicators, none confirmed
        rc, record = run_json(path_traversal, ["--url", f"{self.base}/phperror",
                                               "--param", "file"])
        self.assertEqual(rc, 0)
        self.assertEqual(record["confirmed"], 0)
        self.assertEqual(record["indicators"], 6)

    def test_windows_mode(self):
        rc, record = run_json(path_traversal, ["--url", f"{self.base}/download",
                                               "--param", "file", "--windows",
                                               "--marker", "16-bit app support"])
        self.assertEqual(rc, 1)
        confirmed = {row["payload"] for row in record["findings"] if row["verdict"] == "confirmed"}
        # the "....\" trick survives the lab's "..\"-strip pass (as on real servers);
        # the classic "..\" form is stripped away and fails
        self.assertIn("windows-filtered", confirmed)
        self.assertNotIn("windows-classic", confirmed)


class TestVulnMapper(unittest.TestCase):
    def test_satisfies_tokens(self):
        v = vuln_mapper.version_tuple("1.14.0")
        self.assertTrue(vuln_mapper.satisfies(v, "<1.16.1"))
        self.assertTrue(vuln_mapper.satisfies(v, ">=1.14.0"))
        self.assertFalse(vuln_mapper.satisfies(v, ">=1.17.0"))
        self.assertTrue(vuln_mapper.satisfies(vuln_mapper.version_tuple("2.4.49"), ">=2.4.49"))
        self.assertFalse(vuln_mapper.satisfies(vuln_mapper.version_tuple("2.4.50"), "<2.4.50"))

    def test_version_in_range_or_rules(self):
        rules = [["<1.16.1"], [">=1.17.0", "<1.17.3"]]
        self.assertTrue(vuln_mapper.version_in_range("1.14.0", rules))
        self.assertTrue(vuln_mapper.version_in_range("1.17.2", rules))
        self.assertFalse(vuln_mapper.version_in_range("1.16.2", rules))
        self.assertFalse(vuln_mapper.version_in_range("1.17.3", rules))

    def test_parse_tech_string(self):
        self.assertEqual(vuln_mapper.parse_tech_string("nginx 1.14.0"), ("nginx", "1.14.0"))
        self.assertEqual(vuln_mapper.parse_tech_string("Apache 2.4.49"), ("apache", "2.4.49"))
        self.assertEqual(vuln_mapper.parse_tech_string("jQuery"), ("jquery", None))

    def test_map_matches_and_clean_versions(self):
        rows, notes = vuln_mapper.map_vulnerabilities(["nginx 1.14.0"])
        cves = {row["cve"] for row in rows}
        self.assertIn("CVE-2019-9511..9516", cves)
        self.assertIn("CVE-2021-23017", cves)

        # PHP 7.2.34 is PATCHED against CVE-2019-11043 — must not match
        rows, _ = vuln_mapper.map_vulnerabilities(["PHP 7.2.34"])
        self.assertEqual([r for r in rows if r["cve"] == "CVE-2019-11043"], [])

        rows, _ = vuln_mapper.map_vulnerabilities(["PHP 7.2.23"])
        self.assertIn("CVE-2019-11043", {r["cve"] for r in rows})

        rows, _ = vuln_mapper.map_vulnerabilities(["Apache 2.4.49"])
        self.assertTrue({"CVE-2021-41773", "CVE-2021-42013"} <= {r["cve"] for r in rows})

        rows, _ = vuln_mapper.map_vulnerabilities(["log4j 2.14.1"])
        self.assertIn("CVE-2021-44228", {r["cve"] for r in rows})

    def test_unknown_product_and_no_version(self):
        rows, notes = vuln_mapper.map_vulnerabilities(["jQuery"])
        self.assertEqual(rows, [])
        self.assertTrue(any("no version" in n for n in notes))
        rows, notes = vuln_mapper.map_vulnerabilities(["mysqld 8.0.1"])
        self.assertEqual(rows, [])
        self.assertTrue(any("not in the mini-database" in n for n in notes))

    def test_alias_resolution(self):
        rows, _ = vuln_mapper.map_vulnerabilities(["apache 2.4.49"])
        self.assertIn("CVE-2021-41773", {r["cve"] for r in rows})


class TestVulnMapperCli(LabMixin, unittest.TestCase):
    def test_from_fingerprint_input(self):
        # fingerprint the lab, feed the JSON into vuln-map
        from webtest import fingerprint as fp

        args = make_args(fp, ["--url", f"{self.base}/", "--json"])
        buf = io.StringIO()
        with redirect_stdout(buf), redirect_stderr(io.StringIO()):
            fp.run(args)
        fp_json = json.loads(buf.getvalue())
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(fp_json, fh)
            input_path = fh.name
        self.addCleanup(Path(input_path).unlink)
        rc, record = run_json(vuln_mapper, ["--input", input_path])
        # nginx 1.14.0 -> known HTTP/2 CVEs; the mapper exits 1 when things match
        self.assertEqual(rc, 1)
        self.assertIn("CVE-2019-9511..9516", {m["cve"] for m in record["matches"]})

    def test_no_tech_rejected(self):
        with self.assertRaises(SystemExit):
            vuln_mapper.main([])


if __name__ == "__main__":
    unittest.main()
