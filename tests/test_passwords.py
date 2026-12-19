import argparse
import io
import json
import math
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from core.cli import common_flags
from crypto.passwords import generator, strength_checker, vault


def make_args(module, argv):
    parser = argparse.ArgumentParser(parents=[common_flags()])
    module.add_arguments(parser)
    return parser.parse_args(argv)


class TestGenerator(unittest.TestCase):
    def test_embedded_wordlist_unique_and_large(self):
        self.assertEqual(len(generator.WORDLIST), len(set(generator.WORDLIST)))
        self.assertGreaterEqual(len(generator.WORDLIST), 256)

    def test_password_length_and_classes(self):
        args = make_args(generator, ["password", "--length", "24", "--json"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            generator.run(args)
        pw = json.loads(buf.getvalue())[0]["password"]
        self.assertEqual(len(pw), 24)
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))
        self.assertTrue(any(not c.isalnum() for c in pw))

    def test_no_ambiguous(self):
        args = make_args(generator, ["password", "--length", "40", "--no-ambiguous", "--json"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            generator.run(args)
        pw = json.loads(buf.getvalue())[0]["password"]
        self.assertFalse(set("Il1O0") & set(pw))

    def test_entropy_math(self):
        args = make_args(generator, ["password", "--length", "20", "--no-symbols", "--no-ambiguous", "--json"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            generator.run(args)
        row = json.loads(buf.getvalue())[0]
        # pool = 26 + 26 + 10 - 5 ambiguous = 57
        self.assertEqual(row["pool_size"], 57)
        self.assertAlmostEqual(row["entropy_bits"], 20 * math.log2(57), places=1)

    def test_passphrase_words_and_wordlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            wl = Path(tmp) / "w.txt"
            wl.write_text("alpha\nbravo\ncharlie\ndelta\necho\nfoxtrot\ngolf\nhotel\n"
                          "india\njuliett\nkilo\nlima\nmike\nnovember\noscar\npapa\n")
            args = make_args(generator, ["passphrase", "--words", "6", "--sep", ".",
                                         "--wordlist", str(wl), "--json"])
            buf = io.StringIO()
            with redirect_stdout(buf):
                generator.run(args)
            row = json.loads(buf.getvalue())[0]
            self.assertEqual(row["wordlist_size"], 16)
            self.assertEqual(len(row["passphrase"].split(".")), 6)
            self.assertEqual(row["entropy_bits"], round(6 * math.log2(16), 1))

    def test_passphrase_number_adds_entropy(self):
        with_ = make_args(generator, ["passphrase", "--words", "5", "--number", "--json"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            generator.run(with_)
        row = json.loads(buf.getvalue())[0]
        self.assertAlmostEqual(
            row["entropy_bits"], 5 * math.log2(len(generator.WORDLIST)) + math.log2(100), places=1
        )

    def test_length_shorter_than_classes_rejected(self):
        with self.assertRaises(SystemExit):
            generator.main(["password", "--length", "2"])


class TestStrengthChecker(unittest.TestCase):
    def test_entropy_math(self):
        # lowercase only → pool 26
        self.assertEqual(strength_checker.charset_pool("abcdef"), 26)
        # lower + upper + digit + symbol
        self.assertEqual(strength_checker.charset_pool("aB3!"), 26 + 26 + 10 + 33)

    def test_common_password_detected(self):
        self.assertEqual(strength_checker.common_match("password", []), ["password"])
        self.assertEqual(strength_checker.common_match("S3cure!Passphrase", []), [])

    def test_patterns_detected(self):
        problems = strength_checker.find_patterns("Zzaaabcppp123pass")
        self.assertTrue(any("sequential" in p for p in problems), problems)
        self.assertTrue(any("repeated" in p for p in problems), problems)
        self.assertTrue(strength_checker.find_patterns("aaaa"))

    def test_score_caps(self):
        # a 40-char common password must not score well
        self.assertEqual(strength_checker.score_for(200.0, common=True, pwned=False, patterns=[]), 1)
        self.assertEqual(strength_checker.score_for(200.0, common=False, pwned=True, patterns=[]), 0)
        self.assertEqual(strength_checker.score_for(120.0, common=False, pwned=False, patterns=[]), 4)
        self.assertEqual(strength_checker.score_for(10.0, common=False, pwned=False, patterns=[]), 0)

    def test_hibp_parse(self):
        body = "0018A45C4D1DEF816XXX:5\n00234AC1B:1\n"
        self.assertEqual(strength_checker.parse_hibp_response(body, "0018A45C4D1DEF816XXX"), 5)
        self.assertEqual(strength_checker.parse_hibp_response(body, "FFFFFF"), 0)

    def test_hibp_prefix_is_k_anonymous(self):
        prefix, suffix = strength_checker.hibp_prefix_suffix("password")
        self.assertEqual(len(prefix), 5)
        self.assertEqual(prefix + suffix, strength_checker.__dict__["hashlib"].sha1(b"password").hexdigest().upper())

    def test_run_weak_password_exit_code(self):
        args = make_args(strength_checker, ["--password", "123456", "--json"])
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = strength_checker.run(args)
        self.assertEqual(rc, 1)
        record = json.loads(out.getvalue())
        self.assertEqual(record["score"], 1)

    def test_run_strong_password_exit_code(self):
        args = make_args(strength_checker, ["--password", "L9%vQ2#pWm!xR7$zTq", "--json"])
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = strength_checker.run(args)
        self.assertEqual(rc, 0)
        record = json.loads(out.getvalue())
        self.assertGreaterEqual(record["score"], 3)


class TestVault(unittest.TestCase):
    MASTER = b"master-pass-123"

    def _patch_master(self, master=MASTER):
        original = vault._master_password
        vault._master_password = lambda confirm=False: master
        self.addCleanup(setattr, vault, "_master_password", original)

    def _run(self, argv, expect_rc=0):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = vault.run(make_args(vault, argv))
        self.assertEqual(rc, expect_rc, msg=err.getvalue())
        return out.getvalue()

    def test_lifecycle(self):
        self._patch_master()
        with tempfile.TemporaryDirectory() as tmp:
            vpath = Path(tmp) / "vault.json"
            self._run(["init", "--vault", str(vpath), "--iterations", "1000"])
            self.assertTrue(vpath.is_file())
            self.assertEqual(vpath.stat().st_mode & 0o777, 0o600)

            self._run(["add", "--vault", str(vpath), "--iterations", "1000", "--name", "github",
                       "--username", "me@example.com", "--password", "entry-pass-1"])
            self._run(["add", "--vault", str(vpath), "--iterations", "1000", "--name", "lab",
                       "--username", "labuser", "--password", "entry-pass-2"])

            listing = self._run(["list", "--vault", str(vpath), "--iterations", "1000", "--json"])
            names = [row["name"] for row in json.loads(listing)]
            self.assertEqual(names, ["github", "lab"])

            record = json.loads(self._run(["get", "--vault", str(vpath), "--iterations", "1000",
                                           "--name", "github", "--json"]))
            self.assertEqual(record["password"], "******** (use --show to reveal)")
            revealed = json.loads(self._run(["get", "--vault", str(vpath), "--iterations", "1000",
                                             "--name", "github", "--show", "--json"]))
            self.assertEqual(revealed["password"], "entry-pass-1")

            self._run(["remove", "--vault", str(vpath), "--iterations", "1000", "--name", "lab", "--yes"])
            listing = self._run(["list", "--vault", str(vpath), "--iterations", "1000", "--json"])
            self.assertEqual([row["name"] for row in json.loads(listing)], ["github"])

    def test_wrong_master_password_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            vpath = Path(tmp) / "vault.json"
            self._patch_master()  # init with the real master
            self._run(["init", "--vault", str(vpath), "--iterations", "1000"])
            self._patch_master(master=b"not-the-master")
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    vault.run(make_args(vault, ["list", "--vault", str(vpath)]))
            self.assertEqual(ctx.exception.code, 1)

    def test_add_generated_password_shown_once(self):
        self._patch_master()
        with tempfile.TemporaryDirectory() as tmp:
            vpath = Path(tmp) / "vault.json"
            self._run(["init", "--vault", str(vpath), "--iterations", "1000"])
            out = self._run(["add", "--vault", str(vpath), "--iterations", "1000",
                             "--name", "x", "--username", "u", "--generate", "--length", "16", "--json"])
            record = json.loads(out)
            self.assertEqual(len(record["generated_password"]), 16)
            revealed = json.loads(self._run(["get", "--vault", str(vpath), "--iterations", "1000",
                                             "--name", "x", "--show", "--json"]))
            self.assertEqual(revealed["password"], record["generated_password"])

    def test_duplicate_entry_rejected(self):
        self._patch_master()
        with tempfile.TemporaryDirectory() as tmp:
            vpath = Path(tmp) / "vault.json"
            self._run(["init", "--vault", str(vpath), "--iterations", "1000"])
            self._run(["add", "--vault", str(vpath), "--iterations", "1000",
                       "--name", "dup", "--password", "p1"])
            with self.assertRaises(SystemExit):
                self._run(["add", "--vault", str(vpath), "--iterations", "1000",
                           "--name", "dup", "--password", "p2"])


if __name__ == "__main__":
    unittest.main()
