import argparse
import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from core.cli import common_flags
from crypto.encryption import file_encryptor, key_generator, password_kdf


def make_args(module, argv):
    parser = argparse.ArgumentParser(parents=[common_flags()])
    module.add_arguments(parser)
    return parser.parse_args(argv)


class TestKeyGenerator(unittest.TestCase):
    def test_hex_key_length(self):
        args = make_args(key_generator, ["--bits", "256", "--json"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            key_generator.run(args)
        row = json.loads(buf.getvalue())[0]
        self.assertEqual(len(row["key"]), 64)  # 256 bits as hex

    def test_base64_and_count(self):
        args = make_args(key_generator, ["--bits", "128", "--count", "3", "--format", "base64", "--json"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            key_generator.run(args)
        self.assertEqual(len(json.loads(buf.getvalue())), 3)

    def test_out_file_raw_and_chmod(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "k.bin"
            args = make_args(key_generator, ["--bits", "256", "--out", str(out)])
            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                rc = key_generator.run(args)
            self.assertEqual(rc, 0)
            self.assertEqual(len(out.read_bytes()), 32)
            self.assertEqual(out.stat().st_mode & 0o777, 0o600)

    def test_invalid_bits_rejected(self):
        with self.assertRaises(SystemExit):
            key_generator.main(["--bits", "250"])


class TestFileEncryptor(unittest.TestCase):
    PASSWORD = "correct horse battery staple"

    def _encrypt(self, src, enc, *extra):
        argv = ["encrypt", str(src), "-o", str(enc), "--iterations", "1000",
                "--password", self.PASSWORD, *extra]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return file_encryptor.run(make_args(file_encryptor, argv))

    def _decrypt(self, enc, out, *extra):
        argv = ["decrypt", str(enc), "-o", str(out), "--password", self.PASSWORD, *extra]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return file_encryptor.run(make_args(file_encryptor, argv))

    def test_roundtrip_aesgcm(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, enc, out = Path(tmp) / "a.txt", Path(tmp) / "a.enc", Path(tmp) / "a.out"
            src.write_bytes(b"secret payload \x00\xff binary ok")
            self.assertEqual(self._encrypt(src, enc), 0)
            self.assertEqual(self._decrypt(enc, out), 0)
            self.assertEqual(out.read_bytes(), src.read_bytes())

    def test_roundtrip_chacha20(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, enc, out = Path(tmp) / "b.txt", Path(tmp) / "b.enc", Path(tmp) / "b.out"
            src.write_bytes(b"chacha test")
            self.assertEqual(self._encrypt(src, enc, "--cipher", "chacha20"), 0)
            self.assertEqual(self._decrypt(enc, out), 0)
            self.assertEqual(out.read_bytes(), src.read_bytes())

    def test_wrong_password_fails_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, enc, out = Path(tmp) / "c.txt", Path(tmp) / "c.enc", Path(tmp) / "c.out"
            src.write_bytes(b"data")
            self._encrypt(src, enc)
            argv = ["decrypt", str(enc), "-o", str(out), "--password", "wrong"]
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = file_encryptor.run(make_args(file_encryptor, argv))
            self.assertEqual(rc, 1)
            self.assertFalse(out.exists())

    def test_tampering_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, enc, out = Path(tmp) / "d.txt", Path(tmp) / "d.enc", Path(tmp) / "d.out"
            src.write_bytes(b"data")
            self._encrypt(src, enc)
            blob = bytearray(enc.read_bytes())
            blob[-1] ^= 0x01  # flip a ciphertext bit
            enc.write_bytes(bytes(blob))
            argv = ["decrypt", str(enc), "-o", str(out), "--password", self.PASSWORD]
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = file_encryptor.run(make_args(file_encryptor, argv))
            self.assertEqual(rc, 1)

    def test_header_params_tamper_detected(self):
        # the KDF parameters are part of the AEAD header — swapping them must
        # be refused (implausible-parameter guard) before any derivation runs
        with tempfile.TemporaryDirectory() as tmp:
            src, enc, out = Path(tmp) / "e.txt", Path(tmp) / "e.enc", Path(tmp) / "e.out"
            src.write_bytes(b"data")
            self._encrypt(src, enc)
            blob = bytearray(enc.read_bytes())
            blob[36] ^= 0xFF  # first params byte (iterations high byte)
            enc.write_bytes(bytes(blob))
            argv = ["decrypt", str(enc), "-o", str(out), "--password", self.PASSWORD]
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    file_encryptor.run(make_args(file_encryptor, argv))
            self.assertFalse(out.exists())

    def test_keyfile_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            keyf, src, enc, out = Path(tmp) / "k.bin", Path(tmp) / "f.txt", Path(tmp) / "f.enc", Path(tmp) / "f.out"
            keyf.write_bytes(hashlib.sha256(b"keyfile material").digest())
            src.write_bytes(b"keyfile encryption")
            argv_enc = ["encrypt", str(src), "-o", str(enc), "--key-file", str(keyf)]
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(file_encryptor.run(make_args(file_encryptor, argv_enc)), 0)
            argv_dec = ["decrypt", str(enc), "-o", str(out), "--key-file", str(keyf)]
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(file_encryptor.run(make_args(file_encryptor, argv_dec)), 0)
            self.assertEqual(out.read_bytes(), src.read_bytes())

    def test_info_action(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, enc = Path(tmp) / "g.txt", Path(tmp) / "g.enc"
            src.write_bytes(b"data")
            self._encrypt(src, enc)
            args = make_args(file_encryptor, ["info", str(enc), "--json"])
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = file_encryptor.run(args)
            info = json.loads(buf.getvalue())
            self.assertEqual(rc, 0)
            self.assertEqual(info["cipher"], "aes256gcm")
            self.assertEqual(info["key_source"], "pbkdf2")
            self.assertEqual(info["iterations"], 1000)

    def test_non_gravyard_file_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            plain = Path(tmp) / "plain.txt"
            plain.write_bytes("definitely not encrypted".encode())
            with self.assertRaises(SystemExit):
                file_encryptor.main(["info", str(plain)])


class TestPasswordKdf(unittest.TestCase):
    def test_pbkdf2_derive_matches_reference(self):
        args = make_args(password_kdf, [
            "derive", "--kdf", "pbkdf2", "--password", "pw", "--salt",
            "00" * 16, "--iterations", "1000", "--json",
        ])
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = password_kdf.run(args)
        record = json.loads(buf.getvalue())
        self.assertEqual(rc, 0)
        expected = hashlib.pbkdf2_hmac("sha256", b"pw", bytes.fromhex("00" * 16), 1000, dklen=32)
        self.assertEqual(record["key_hex"], expected.hex())

    def test_different_salts_differ(self):
        def derive(salt):
            args = make_args(password_kdf, [
                "derive", "--kdf", "pbkdf2", "--password", "pw", "--salt",
                salt, "--iterations", "100", "--json",
            ])
            buf = io.StringIO()
            with redirect_stdout(buf):
                password_kdf.run(args)
            return json.loads(buf.getvalue())["key_hex"]

        self.assertNotEqual(derive("00" * 16), derive("01" * 16))

    def test_benchmark_smoke(self):
        args = make_args(password_kdf, ["benchmark", "--test-iters", "500", "--json"])
        buf = io.StringIO()
        with redirect_stdout(buf), redirect_stderr(io.StringIO()):
            rc = password_kdf.run(args)
        rows = json.loads(buf.getvalue())
        self.assertEqual(rc, 0)
        self.assertEqual(rows[0]["kdf"], "pbkdf2_sha256")
        self.assertGreater(rows[0]["est_recommended_s"], 0)


if __name__ == "__main__":
    unittest.main()
