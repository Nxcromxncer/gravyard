import argparse
import hashlib
import hmac
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from core.cli import common_flags
from crypto.hashing import hash_cracker, hash_generator, hash_id, hmac_tool


def make_args(module, argv):
    parser = argparse.ArgumentParser(parents=[common_flags()])
    module.add_arguments(parser)
    return parser.parse_args(argv)


class TestHashGenerator(unittest.TestCase):
    def test_sha256_known_vector(self):
        args = make_args(hash_generator, ["--text", "abc", "--algo", "sha256"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = hash_generator.run(args)
        self.assertEqual(rc, 0)
        self.assertIn(hashlib.sha256(b"abc").hexdigest(), buf.getvalue())

    def test_all_algorithms(self):
        args = make_args(hash_generator, ["--text", "abc", "--all", "--json"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = hash_generator.run(args)
        payload = json.loads(buf.getvalue())
        self.assertEqual(rc, 0)
        digests = {h["algorithm"]: h["digest"] for h in payload["hashes"]}
        self.assertEqual(digests["sha256"], hashlib.sha256(b"abc").hexdigest())
        self.assertEqual(digests["sha3-256"], hashlib.sha3_256(b"abc").hexdigest())
        self.assertEqual(digests["blake2s"], hashlib.blake2s(b"abc").hexdigest())

    def test_check_mismatch_exit_code(self):
        args = make_args(hash_generator, ["--text", "abc", "--algo", "sha256", "--check", "00" * 32])
        buf_out, buf_err = io.StringIO(), io.StringIO()
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            rc = hash_generator.run(args)
        self.assertEqual(rc, 1)

    def test_file_hashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "f.bin"
            path.write_bytes(b"hello file")
            args = make_args(hash_generator, ["--file", str(path), "--algo", "sha256", "--json"])
            buf = io.StringIO()
            with redirect_stdout(buf):
                hash_generator.run(args)
            self.assertEqual(
                json.loads(buf.getvalue())["hashes"][0]["digest"],
                hashlib.sha256(b"hello file").hexdigest(),
            )

    def test_both_text_and_file_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            argv = ["--text", "a", "--file", str(Path(tmp) / "x")]
            with self.assertRaises(SystemExit):
                hash_generator.main(argv)


class TestHashId(unittest.TestCase):
    def test_md5(self):
        result = hash_id.identify("d41d8cd98f00b204e9800998ecf8427e")
        self.assertEqual(result["candidates"][0]["name"], "MD5")

    def test_sha256(self):
        result = hash_id.identify("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual(result["candidates"][0]["name"], "SHA-256")

    def test_sha512(self):
        result = hash_id.identify("a" * 128)
        self.assertEqual(result["candidates"][0]["name"], "SHA-512")

    def test_uppercase_32hex_flags_ntlm_first(self):
        result = hash_id.identify("31D6CFE0D16AE931B73C59D7E0C089C0")
        self.assertEqual(result["candidates"][0]["name"], "NTLM")

    def test_bcrypt_definitive(self):
        result = hash_id.identify("$2b$12$C6UzMDM.H6dfI/f/IKcEeO7ZbKZBQyWt8ej8gWqRtH1dGwGzFJ0mW")
        self.assertEqual(result["candidates"][0]["name"], "bcrypt")
        self.assertEqual(result["candidates"][0]["match"], "definitive")

    def test_sha512crypt(self):
        result = hash_id.identify("$6$saltstring$hashhashhash")
        self.assertEqual(result["candidates"][0]["name"], "sha512crypt")

    def test_argon2(self):
        result = hash_id.identify("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$hash")
        self.assertEqual(result["candidates"][0]["name"], "Argon2")

    def test_nonstandard_length(self):
        result = hash_id.identify("abcd")
        self.assertIsNone(result["candidates"] or None)
        self.assertIn("not a standard digest length", result["note"])


class TestHashCracker(unittest.TestCase):
    def test_md4_test_vectors(self):
        # RFC 1320 vectors
        self.assertEqual(hash_cracker._md4(b"").hex(), "31d6cfe0d16ae931b73c59d7e0c089c0")
        self.assertEqual(hash_cracker._md4(b"a").hex(), "bde52cb31de33e46245e05fbdbd6fb24")
        self.assertEqual(hash_cracker._md4(b"abc").hex(), "a448017aaf21d8525fc10ae87aa6729d")
        # NTLM is MD4 of the UTF-16LE password
        self.assertEqual(
            hash_cracker._md4("password".encode("utf-16le")).hex(),
            "8846f7eaee8fb117ad06bdd830b7586c",
        )

    def test_dictionary_crack(self):
        target = hashlib.md5(b"hello123").hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            wl = Path(tmp) / "w.txt"
            wl.write_text("nope\nfoo\nhello123\nbar\n")
            args = make_args(hash_cracker, [target, "--wordlist", str(wl)])
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = hash_cracker.run(args)
        self.assertEqual(rc, 0)
        self.assertIn("hello123", out.getvalue())

    def test_dictionary_not_found_exit_code(self):
        target = hashlib.md5(b"absent-password").hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            wl = Path(tmp) / "w.txt"
            wl.write_text("a\nb\nc\n")
            args = make_args(hash_cracker, [target, "--wordlist", str(wl)])
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = hash_cracker.run(args)
        self.assertEqual(rc, 1)

    def test_brute_mode(self):
        target = hashlib.md5(b"ab2").hexdigest()
        args = make_args(
            hash_cracker, [target, "--brute", "--charset", "ab2", "--max-len", "3"]
        )
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = hash_cracker.run(args)
        self.assertEqual(rc, 0)
        self.assertIn("ab2", out.getvalue())

    def test_salted_suffix(self):
        target = hashlib.md5(b"wordsalt").hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            wl = Path(tmp) / "w.txt"
            wl.write_text("word\n")
            args = make_args(
                hash_cracker, [target, "--wordlist", str(wl), "--salt", "salt", "--salt-position", "suffix"]
            )
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = hash_cracker.run(args)
        self.assertEqual(rc, 0)

    def test_ntlm_crack(self):
        target = hash_cracker._md4("hunter2".encode("utf-16le")).hex()
        with tempfile.TemporaryDirectory() as tmp:
            wl = Path(tmp) / "w.txt"
            wl.write_text("password\nhunter2\n")
            args = make_args(hash_cracker, [target, "--algo", "ntlm", "--wordlist", str(wl)])
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = hash_cracker.run(args)
        self.assertEqual(rc, 0)

    def test_no_mode_rejected(self):
        with self.assertRaises(SystemExit):
            hash_cracker.main(["5d41402abc4b2a76b9719d911017c592"])


class TestHmac(unittest.TestCase):
    def test_generate_then_verify(self):
        gen = make_args(hmac_tool, ["generate", "--text", "msg", "--key", "k", "--json"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = hmac_tool.run(gen)
        self.assertEqual(rc, 0)
        mac = json.loads(buf.getvalue())["mac"]
        self.assertEqual(mac, hmac.new(b"k", b"msg", "sha256").hexdigest())

        ver = make_args(hmac_tool, ["verify", "--text", "msg", "--key", "k", "--mac", mac, "--json"])
        out = io.StringIO()
        with redirect_stdout(out):
            rc = hmac_tool.run(ver)
        self.assertEqual(rc, 0)

    def test_verify_mismatch_exit_code(self):
        ver = make_args(
            hmac_tool, ["verify", "--text", "msg", "--key", "k", "--mac", "00" * 32, "--json"]
        )
        out = io.StringIO()
        with redirect_stdout(out):
            rc = hmac_tool.run(ver)
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
