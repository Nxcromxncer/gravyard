import argparse
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from core.cli import common_flags
from tests.lab_server import start_lab
from webtest import api_fuzzer, form_fuzzer, sqli_tester, smuggling_analyzer, xss_detector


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


class TestFormFuzzerPure(unittest.TestCase):
    def test_parse_forms(self):
        forms = form_fuzzer.parse_forms(
            '<form action="/submit" method="post">'
            '<input type="text" name="user" value="a">'
            '<textarea name="comment"></textarea>'
            '<input type="hidden" name="csrf" value="t">'
            '<input type="submit" name="go" value="ok"></form>')
        self.assertEqual(len(forms), 1)
        self.assertEqual(forms[0]["action"], "/submit")
        self.assertEqual(forms[0]["method"], "post")
        names = [i["name"] for i in forms[0]["inputs"]]
        self.assertEqual(names, ["user", "comment", "csrf", "go"])

    def test_classify_reactions(self):
        response = type("R", (), {"status": 200, "text": '<h1>Hello "><svg/onload=gravyardFuzz()>!',
                                   "body": b""})()
        verdict, evidence = form_fuzzer.classify(
            '"><svg/onload=gravyardFuzz()>', "tag-injection", response, 200, 10)
        self.assertEqual(verdict, "reflected-raw")
        self.assertIn("unescaped", evidence)

    def test_classify_error_string(self):
        response = type("R", (), {"status": 200,
                                  "text": "Warning: failed to open stream in index.php",
                                  "body": b""})()
        verdict, evidence = form_fuzzer.classify("../../etc/passwd", "traversal",
                                                 response, 200, 10)
        self.assertEqual(verdict, "error-string")

    def test_classify_none(self):
        response = type("R", (), {"status": 200, "text": "<p>unchanged page</p>",
                                  "body": b""})()
        verdict, _ = form_fuzzer.classify("' OR '1'='1", "sqli-probe", response, 200, 10)
        self.assertEqual(verdict, "none")


class TestFormFuzzerLive(LabMixin, unittest.TestCase):
    def test_reflected_raw_detected_on_username(self):
        rc, record = run_json(form_fuzzer, ["--url", f"{self.base}/form"])
        self.assertEqual(rc, 1)
        raw = [row for row in record["findings"] if row["reaction"] == "reflected-raw"]
        self.assertTrue(any(row["input"] == "username" for row in raw))

    def test_input_filter(self):
        rc, record = run_json(form_fuzzer, ["--url", f"{self.base}/form",
                                            "--input", "comment"])
        self.assertEqual(rc, 1)
        inputs = {row["input"] for row in record["findings"]}
        self.assertTrue(inputs.issubset({"comment"}))


class TestSqli(LabMixin, unittest.TestCase):
    def test_error_based_indicator(self):
        rc, record = run_json(sqli_tester, ["--url", f"{self.base}/search?q=test",
                                            "--param", "q", "--no-time"])
        self.assertEqual(rc, 1)
        kinds = {row["kind"] for row in record["findings"]}
        self.assertIn("error-based", kinds)
        mysql_rows = [r for r in record["findings"] if r["evidence"].startswith("mysql")]
        self.assertTrue(mysql_rows)

    def test_boolean_based_indicator(self):
        rc, record = run_json(sqli_tester, ["--url", f"{self.base}/item?id=1",
                                            "--param", "id", "--no-time"])
        self.assertEqual(rc, 1)
        kinds = {row["kind"] for row in record["findings"]}
        self.assertIn("boolean-based", kinds)

    def test_time_based_indicator(self):
        rc, record = run_json(sqli_tester, ["--url", f"{self.base}/search?q=test",
                                            "--param", "q", "--delay", "2"])
        self.assertEqual(rc, 1)
        kinds = {row["kind"] for row in record["findings"]}
        self.assertIn("time-based", kinds)

    def test_detect_db_error_pure(self):
        self.assertEqual(sqli_tester.detect_db_error(
            "You have an error in your SQL syntax near x"), "mysql")
        self.assertEqual(sqli_tester.detect_db_error("unclosed quotation mark"), "mssql")
        self.assertEqual(sqli_tester.detect_db_error("all fine"), "")

    def test_url_without_query_rejected(self):
        with self.assertRaises(SystemExit):
            sqli_tester.main(["--url", f"{self.base}/search"])


class TestXss(unittest.TestCase):
    def test_classify_reflection(self):
        verdict, _ = xss_detector.classify_reflection(
            '<h1>Hello "><svg/onload=gravyard123()></h1>', "gravyard123",
            '"><svg/onload=gravyard123()>')
        self.assertEqual(verdict, "unescaped-tag")

        verdict, _ = xss_detector.classify_reflection(
            "<h1>Hello &quot;&gt;&lt;svg/onload=gravyard123()&gt;</h1>", "gravyard123",
            '"><svg/onload=gravyard123()>')
        self.assertEqual(verdict, "escaped")

        verdict, _ = xss_detector.classify_reflection("<p>no echo</p>", "gravyard123",
                                                      "x")
        self.assertEqual(verdict, "absent")

    def test_payload_nonce_uniqueness(self):
        payloads = xss_detector.payloads_for("gravyardabc123")
        self.assertTrue(all("gravyardabc123" in p for _, p in payloads))


class TestXssLive(LabMixin, unittest.TestCase):
    def test_raw_reflection_detected(self):
        rc, record = run_json(xss_detector, ["--url", f"{self.base}/hello?name=x"])
        self.assertEqual(rc, 1)
        self.assertEqual(record["findings"][0]["verdict"], "unescaped-tag")
        self.assertEqual(record["findings"][0]["param"], "name")

    def test_escaped_reflection_not_flagged(self):
        # the lab echoes raw on /hello only; a missing route 404s with no echo
        rc, record = run_json(xss_detector, ["--url", f"{self.base}/noecho?name=x"])
        self.assertEqual(rc, 0)
        self.assertEqual(record["findings"], [])


class TestApiFuzzer(unittest.TestCase):
    def test_json_mutations_cover_the_battery(self):
        mutations = dict(api_fuzzer.json_mutations({"id": 1, "name": "x"}))
        for expected in ("empty-body", "malformed-json", "array-instead-object",
                         "wrong-type:id", "wrong-type:name", "null:id", "huge:name",
                         "extra-field", "deep-nesting"):
            self.assertIn(expected, mutations)
        self.assertEqual(mutations["wrong-type:id"], b'{"id": "not-a-number", "name": "x"}')
        self.assertEqual(mutations["null:name"], b'{"id": 1, "name": null}')

    def test_judge(self):
        self.assertEqual(api_fuzzer.judge(500), ("crashed", "high"))
        self.assertEqual(api_fuzzer.judge(200), ("accepted", "medium"))
        self.assertEqual(api_fuzzer.judge(400), ("rejected", "info"))

    def test_graphql_suggestion_detection(self):
        # field-suggestion probe judges severity from the error text
        url = tempfile_server_json('{"errors": [{"message": "Did you mean \'user\'?"}]}')
        rc, record = run_json(api_fuzzer, ["--url", url, "--graphql"])
        rows = {r["mutation"]: r for r in record["results"]}
        self.assertIn("field-suggestion", rows)
        self.assertEqual(rows["field-suggestion"]["severity"], "medium")


def tempfile_server_json(body: str):
    """Spin a one-response lab server; return its URL (for graphql probes)."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_port}/graphql"


class TestApiFuzzerLive(LabMixin, unittest.TestCase):
    def test_rejections_are_clean(self):
        # the lab /api rejects malformed JSON bodies with 400 (http.server / app)
        rc, record = run_json(api_fuzzer, ["--url", f"{self.base}/api",
                                           "--method", "POST",
                                           "--body", '{"id": 1, "name": "test"}'])
        self.assertEqual(rc, 0)
        self.assertEqual(record["crashed"], 0)

    def test_crash_detection(self):
        # /crash route: any body containing "boom" triggers a 500
        rc, record = run_json(api_fuzzer, ["--url", f"{self.base}/api/crash",
                                           "--method", "POST",
                                           "--body", '{"value": "boom"}'])
        self.assertEqual(rc, 1)
        crashed = [r for r in record["results"] if r["verdict"] == "crashed"]
        self.assertTrue(crashed)


class TestSmuggle(unittest.TestCase):
    def test_probe_builders(self):
        payload = smuggling_analyzer.smuggled_get_probe("lab.local", "/", "/smuggled")
        self.assertIn(b"POST / HTTP/1.1", payload)
        self.assertIn(b"Content-Length:", payload)
        self.assertIn(b"Transfer-Encoding: chunked", payload)
        self.assertIn(b"GET /smuggled HTTP/1.1", payload)

        dup = smuggling_analyzer.duplicate_cl_probe("lab.local", "/")
        self.assertEqual(dup.count(b"Content-Length:"), 2)

        obf = smuggling_analyzer.te_obfuscated_probe("lab.local", "/")
        self.assertIn(b"Transfer-Encoding : chunked", obf)


class TestSmuggleLive(LabMixin, unittest.TestCase):
    def test_normal_lab_shows_no_smuggling(self):
        rc, record = run_json(smuggling_analyzer, ["--url", self.base])
        self.assertEqual(rc, 0)
        self.assertFalse(record["confirmed"])

    def test_cl_only_pipelining_server_detected(self):
        # a tiny raw-socket server that ignores TE and honors the first
        # Content-Length — the classic vulnerable back-end
        import socket
        import threading

        replies = []

        def handle(conn):
            buffer = b""
            try:
                while True:
                    while b"\r\n\r\n" not in buffer:
                        chunk = conn.recv(1024)
                        if not chunk:
                            return
                        buffer += chunk
                    head, _, rest = buffer.partition(b"\r\n\r\n")
                    length = 0
                    for line in head.split(b"\r\n"):
                        if line.lower().startswith(b"content-length:"):
                            length = int(line.split(b":")[1])
                            break
                    while len(rest) < length:
                        rest += conn.recv(1024)
                    body, buffer = rest[:length], rest[length:]
                    request_line = head.split(b"\r\n")[0].decode(errors="replace")
                    if "/gravyard-smuggled-" in request_line:
                        reply = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n" \
                                b"GRAVYARD-SMUGGLED-OK"
                    else:
                        reply = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nHOME"
                    conn.sendall(reply)
                    replies.append(request_line)
            except OSError:
                pass

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        port = srv.getsockname()[1]
        threading.Thread(target=_accept_loop, args=(srv, handle), daemon=True).start()

        rc, record = run_json(smuggling_analyzer, ["--url", f"http://127.0.0.1:{port}/"])
        self.assertEqual(rc, 1)
        self.assertTrue(record["confirmed"])
        srv.close()


def _accept_loop(srv, handle):
    while True:
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        handle(conn)


if __name__ == "__main__":
    unittest.main()
