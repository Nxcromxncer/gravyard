import argparse
import datetime
import io
import json
import secrets
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from core.cli import common_flags
from crypto.analysis import benchmark, entropy_analyzer
from crypto.steganography import image_stego
from crypto.tls import certificate_inspector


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


def _pillow_available() -> bool:
    try:
        import PIL  # noqa: F401

        return True
    except ImportError:
        return False


class TestEntropy(unittest.TestCase):
    def test_low_entropy_text(self):
        rc, record = run_json(entropy_analyzer, ["--text", "hello world, " * 100])
        self.assertEqual(rc, 0)
        self.assertLess(record["entropy_bits_per_byte"], 6.0)
        self.assertIn("low entropy", record["verdict"])

    def test_random_bytes_max_entropy(self):
        record = entropy_analyzer.analyze(secrets.token_bytes(4096))
        self.assertGreater(record["entropy_bits_per_byte"], 7.9)
        self.assertIn("random", record["verdict"])
        self.assertLess(record["chi_square_vs_uniform"], 400)

    def test_encrypted_blob_looks_random(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        key = secrets.token_bytes(32)
        blob = AESGCM(key).encrypt(secrets.token_bytes(12), b"secret" * 500, None)
        record = entropy_analyzer.analyze(blob)
        self.assertGreater(record["entropy_bits_per_byte"], 7.9)

    def test_sample_respected(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "big.bin"
            f.write_bytes(secrets.token_bytes(100_000))
            rc, record = run_json(entropy_analyzer, ["--file", str(f), "--sample", "1000"])
            self.assertEqual(rc, 0)
            self.assertEqual(record["bytes"], 1000)

    def test_empty_input_rejected(self):
        with self.assertRaises(SystemExit):
            entropy_analyzer.main(["--text", ""])


class TestBenchmark(unittest.TestCase):
    def test_smoke_small(self):
        rc, rows = run_json(benchmark, ["--mb", "1", "--iters", "1"])
        self.assertEqual(rc, 0)
        names = {r["algorithm"] for r in rows}
        self.assertIn("sha256", names)
        self.assertIn("md5", names)
        if any(r["algorithm"] in ("aes256gcm", "chacha20poly1305") for r in rows):
            self.assertIn("aes256gcm", names)
        for row in rows:
            self.assertGreater(row["mb_per_s"], 0)

    def test_invalid_args(self):
        with self.assertRaises(SystemExit):
            benchmark.main(["--mb", "0"])


class _Cert:
    """A locally generated self-signed certificate (DER bytes) for parser tests."""

    @classmethod
    def der(cls):
        if not hasattr(cls, "_der"):
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.x509.oid import NameOID

            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.local")])
            now = datetime.datetime.now(datetime.timezone.utc)
            cert = (
                x509.CertificateBuilder()
                .subject_name(name)
                .issuer_name(name)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=30))
                .add_extension(
                    x509.SubjectAlternativeName([x509.DNSName("lab.local")]), critical=False
                )
                .sign(key, hashes.SHA256())
            )
            cls._der = cert.public_bytes(serialization.Encoding.DER)
        return cls._der


class TestTlsInspector(unittest.TestCase):
    def test_parses_local_certificate(self):
        negotiated = {"tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384"}
        record = certificate_inspector._describe_certificate(_Cert.der(), negotiated)
        self.assertEqual(record["subject"], "CN=lab.local")
        self.assertEqual(record["issuer"], "CN=lab.local")
        self.assertIn("lab.local", record["sans"])
        self.assertEqual(record["key"], "RSA 2048-bit")
        self.assertEqual(record["tls_version"], "TLSv1.3")
        self.assertTrue(any("self-signed" in f for f in record["flags"]))
        self.assertFalse(any("EXPIRED" in f for f in record["flags"]))
        self.assertGreater(record["expires_in_days"], 28)

    def test_expired_certificate_flagged(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "old.local")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=40))
            .not_valid_after(now - datetime.timedelta(days=10))
            .sign(key, hashes.SHA256())
        )
        record = certificate_inspector._describe_certificate(
            cert.public_bytes(serialization.Encoding.DER), {})
        self.assertTrue(any("EXPIRED" in f for f in record["flags"]))

    def test_version_table_covers_the_standards(self):
        names = [v[0] for v in certificate_inspector.TLS_VERSIONS]
        self.assertEqual(names, ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"])


@unittest.skipUnless(_pillow_available(), "Pillow not installed")
class TestStego(unittest.TestCase):
    MSG = "meet at dawn by the old bridge"

    def test_message_to_image_workflow(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "auto.png"
            rc, record = run_json(image_stego, ["hide", "--msg", self.MSG, "-o", str(out)])
            self.assertEqual(rc, 0)
            self.assertIn("generated", record["cover"])
            self.assertTrue(out.is_file())
            extracted = self._extract(out)
            self.assertEqual(extracted, self.MSG)

    def test_hide_in_provided_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            cover = Path(tmp) / "cover.png"
            self._make_photo(cover, 64, 64)
            out = Path(tmp) / "cover-stego.png"
            rc, record = run_json(image_stego, ["hide", "--msg", self.MSG,
                                                "--image", str(cover), "-o", str(out)])
            self.assertEqual(rc, 0)
            self.assertIn("provided", record["cover"])
            self.assertEqual(self._extract(out), self.MSG)

    def test_interactive_ask_uses_provided_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            cover = Path(tmp) / "asked.png"
            self._make_photo(cover, 48, 48)
            out = Path(tmp) / "asked-stego.png"
            import builtins

            original = builtins.input
            builtins.input = lambda *a, **k: str(cover)
            try:
                rc, record = run_json(image_stego, ["hide", "--msg", "via ask", "-o", str(out)])
            finally:
                builtins.input = original
            self.assertEqual(rc, 0)
            self.assertIn("provided", record["cover"])
            self.assertEqual(self._extract(out), "via ask")

    def test_interactive_blank_answer_generates(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "gen.png"
            args = make_args(image_stego, ["hide", "--msg", "blank ask", "-o", str(out)])
            import builtins

            original = builtins.input
            builtins.input = lambda *a, **k: ""
            try:
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    rc = image_stego.run(args)
            finally:
                builtins.input = original
            self.assertEqual(rc, 0)
            self.assertTrue(out.is_file())

    def test_passphrase_roundtrip_and_wrong_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "locked.png"
            run_json(image_stego, ["hide", "--msg", self.MSG, "--passphrase", "pepper",
                                   "-o", str(out)])
            rc, _ = run_json(image_stego, ["extract", "--image", str(out),
                                           "--passphrase", "pepper"])
            self.assertEqual(rc, 0)
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    image_stego.run(make_args(image_stego, ["extract", "--image", str(out),
                                                            "--passphrase", "salt"]))

    def test_capacity_exceeded_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            cover = Path(tmp) / "tiny.png"
            self._make_photo(cover, 4, 4)  # 48 bytes capacity
            with self.assertRaises(SystemExit):
                image_stego.main(["hide", "--msg", "x" * 200, "--image", str(cover)])

    def test_jpeg_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            cover = Path(tmp) / "photo.jpg"
            self._make_photo(cover, 64, 64, fmt="JPEG")
            with self.assertRaises(SystemExit):
                image_stego.main(["hide", "--msg", "hi", "--image", str(cover)])

    def test_analyze_flags_stego_carrier(self):
        with tempfile.TemporaryDirectory() as tmp:
            clean = Path(tmp) / "clean.png"
            stego = Path(tmp) / "stego.png"
            self._make_photo(clean, 180, 180)  # capacity: 180*180*3 bits = 12.150 bytes
            # fill ~96% of the LSB plane with truly random bytes — small
            # payloads are genuinely hard to detect, and low-entropy ASCII
            # payloads (LSB structure) would rightly look "clean" here
            msgfile = Path(tmp) / "secret.bin"
            msgfile.write_bytes(secrets.token_bytes(12000))
            run_json(image_stego, ["hide", "--msg-file", str(msgfile), "--image", str(clean),
                                   "-o", str(stego)])
            _, clean_report = run_json(image_stego, ["analyze", "--image", str(clean)])
            _, stego_report = run_json(image_stego, ["analyze", "--image", str(stego)])
            self.assertGreater(stego_report["lsb_plane_entropy"],
                               clean_report["lsb_plane_entropy"])
            self.assertGreater(stego_report["lsb_plane_entropy"], 7.5)
            self.assertIn("hidden LSB data", stego_report["verdict"])

    def _make_photo(self, path: Path, w: int, h: int, fmt="PNG"):
        from PIL import Image

        # gradient + shapes = image-like structure (non-noise) for the detector
        raw = bytearray()
        for y in range(h):
            for x in range(w):
                raw += bytes(((x * 4) % 256, (y * 4) % 256, ((x + y) * 2) % 256))
        Image.frombytes("RGB", (w, h), bytes(raw)).save(path, format=fmt)

    def _extract(self, image_path: Path) -> str:
        buf = io.StringIO()
        with redirect_stdout(buf), redirect_stderr(io.StringIO()):
            rc = image_stego.run(make_args(image_stego, ["extract", "--image", str(image_path)]))
        assert rc == 0
        return buf.getvalue().strip()


if __name__ == "__main__":
    unittest.main()
