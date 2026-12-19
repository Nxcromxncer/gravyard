import argparse
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from core.cli import common_flags
from tests.lab_server import start_lab, start_ws_lab
from webtest import auth_tester, authz_tester, rate_limit, websocket_tester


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


class TestAuthPure(unittest.TestCase):
    def test_messages_differ(self):
        a = type("R", (), {"status": 401, "body": b"Invalid password", "text": "Invalid password"})()
        b = type("R", (), {"status": 401, "body": b"No such user", "text": "No such user"})()
        c = type("R", (), {"status": 401, "body": b"Invalid password", "text": "Invalid password"})()
        self.assertTrue(auth_tester.messages_differ(a, b))
        self.assertFalse(auth_tester.messages_differ(a, c))


class TestAuthLive(LabMixin, unittest.TestCase):
    def test_username_enumeration_detected(self):
        # the lab answers "Invalid password" for admin but "No such user" for others
        rc, record = run_json(auth_tester, ["--url", f"{self.base}/login",
                                            "--username", "admin", "--password", "wrong"])
        self.assertEqual(rc, 1)
        checks = {row["check"] for row in record["findings"]}
        self.assertIn("username-enumeration", checks)

    def test_cleartext_flagged(self):
        rc, record = run_json(auth_tester, ["--url", f"{self.base}/login",
                                            "--username", "admin", "--password", "wrong"])
        checks = {row["check"] for row in record["findings"]}
        self.assertIn("cleartext-credentials", checks)  # lab is http://

    def test_no_password_echo(self):
        rc, record = run_json(auth_tester, ["--url", f"{self.base}/login",
                                            "--username", "admin", "--password", "wrong"])
        checks = {row["check"] for row in record["findings"]}
        self.assertNotIn("password-echo", checks)


class TestAuthz(LabMixin, unittest.TestCase):
    def test_idor_detected(self):
        # the lab serves invoice/2 to alice (no ownership check) — classic IDOR
        rc, record = run_json(authz_tester, [
            "--url-a", f"{self.base}/api/invoice/1",
            "--url-b", f"{self.base}/api/invoice/2",
            "--cred-a", "Authorization: Bearer alice-token",
            "--cred-b", "Authorization: Bearer bob-token",
            "--anon"])
        self.assertEqual(rc, 1)
        checks = {row["check"] for row in record["findings"]}
        self.assertTrue(any("IDOR" in c for c in checks), record["findings"])

    def test_unauthenticated_access_correctly_absent(self):
        # the lab requires credentials on /api/invoice/* — the tool must NOT
        # invent an unauthenticated-access finding here
        rc, record = run_json(authz_tester, [
            "--url-a", f"{self.base}/api/invoice/1",
            "--url-b", f"{self.base}/api/invoice/2",
            "--cred-a", "Authorization: Bearer alice-token",
            "--cred-b", "Authorization: Bearer bob-token",
            "--anon"])
        checks = {row["check"] for row in record["findings"]}
        self.assertFalse(any("unauthenticated" in c for c in checks))

    def test_matrix_built(self):
        rc, record = run_json(authz_tester, [
            "--url-a", f"{self.base}/api/invoice/1",
            "--url-b", f"{self.base}/api/invoice/2",
            "--cred-a", "Authorization: Bearer alice-token",
            "--cred-b", "Authorization: Bearer bob-token"])
        self.assertEqual(len(record["matrix"]), 4)
        statuses = {(m["identity"], m["object"]): m["status"] for m in record["matrix"]}
        self.assertEqual(statuses[("A", "A")], 200)
        self.assertEqual(statuses[("B", "B")], 200)


class TestRateLimit(LabMixin, unittest.TestCase):
    def test_throttled_endpoint_detected(self):
        # the lab throttles /api/throttled after 5 requests
        rc, record = run_json(rate_limit, ["--url", f"{self.base}/api/throttled",
                                           "--method", "POST", "--requests", "10"])
        self.assertEqual(rc, 0)
        self.assertTrue(record["verdict"].startswith("throttled after"))

    def test_unlimited_endpoint_flagged(self):
        rc, record = run_json(rate_limit, ["--url", f"{self.base}/api/unlimited",
                                           "--method", "POST", "--requests", "10"])
        self.assertEqual(rc, 1)
        self.assertEqual(record["verdict"], "no rate limiting observed")

    def test_analyze_pure(self):
        verdict, severity, _ = rate_limit.analyze([200] * 30, [0.05] * 30, [""] * 30)
        self.assertEqual(verdict, "no rate limiting observed")
        self.assertEqual(severity, "high")
        verdict, _, _ = rate_limit.analyze([200] * 5 + [429] * 25, [0.05] * 30, ["10"] * 25)
        self.assertTrue(verdict.startswith("throttled after 6"))

    def test_request_cap(self):
        with self.assertRaises(SystemExit):
            rate_limit.main(["--url", f"{self.base}/api/unlimited", "--requests", "500"])


class TestWebSocket(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ws_port, _ = start_ws_lab()

    def test_vulnerable_ws_flagged(self):
        rc, record = run_json(websocket_tester, ["--url", f"ws://127.0.0.1:{self.ws_port}/ws"])
        self.assertEqual(rc, 1)
        checks = {row["check"] for row in record["findings"]}
        self.assertIn("arbitrary Origin accepted (CSWSH)", checks)
        self.assertIn("messages processed pre-authentication", checks)

    def test_strict_ws_clean(self):
        rc, record = run_json(websocket_tester, ["--url",
                                                 f"ws://127.0.0.1:{self.ws_port}/ws-strict"])
        self.assertEqual(rc, 0)
        probes = {p["origin"]: p["handshake"] for p in record["probes"]}
        # /ws-strict rejects every non-lab Origin — including a missing one
        self.assertIn("rejected", probes["https://evil.example"])
        self.assertIn("rejected", probes["(none)"])

    def test_cleartext_flagged(self):
        rc, record = run_json(websocket_tester, ["--url", f"ws://127.0.0.1:{self.ws_port}/ws"])
        checks = {row["check"] for row in record["findings"]}
        self.assertIn("cleartext transport", checks)

    def test_ws_url_required(self):
        with self.assertRaises(SystemExit):
            websocket_tester.main(["--url", "http://127.0.0.1:1/ws"])


if __name__ == "__main__":
    unittest.main()
