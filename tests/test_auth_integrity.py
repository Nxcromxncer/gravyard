import argparse
import base64
import hashlib
import hmac
import io
import json
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from core.cli import common_flags
from crypto.asymmetric import ed25519, keypair
from crypto.authentication import jwt_inspector, jwt_tester
from crypto.signatures import digital_signature, integrity, signature_verifier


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


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_hs256_token(claims: dict, secret: str, alg="HS256", include_exp=True):
    header = {"alg": alg, "typ": "JWT"}
    payload = {**claims}
    if include_exp:
        payload["exp"] = int(time.time()) + 3600
    h = b64u(json.dumps(header, separators=(",", ":")).encode())
    p = b64u(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{b64u(sig)}"


class TestJwtInspector(unittest.TestCase):
    def test_decodes_and_summarizes(self):
        token = make_hs256_token({"sub": "alice"}, "s3cret")
        rc, record = run_json(jwt_inspector, [token])
        self.assertEqual(rc, 0)
        self.assertEqual(record["alg"], "HS256")
        self.assertEqual(record["claims"]["sub"], "alice")
        self.assertEqual(record["signature_bits"], 256)
        self.assertTrue(any("symmetric" in f for f in record["flags"]))
        self.assertNotIn("token EXPIRED", " ".join(record["flags"]))

    def test_expired_token_flagged(self):
        token = make_hs256_token({"sub": "alice"}, "s3cret", include_exp=False)
        # craft an already-expired variant
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {"sub": "alice", "exp": int(time.time()) - 7200}
        h = b64u(json.dumps(header).encode())
        p = b64u(json.dumps(payload).encode())
        sig = hmac.new(b"s3cret", f"{h}.{p}".encode(), hashlib.sha256).digest()
        rc, record = run_json(jwt_inspector, [f"{h}.{p}.{b64u(sig)}"])
        self.assertTrue(any("EXPIRED" in f for f in record["flags"]))

    def test_alg_none_flagged_critical(self):
        h = b64u(b'{"alg":"none","typ":"JWT"}')
        p = b64u(b'{"sub":"eve"}')
        rc, record = run_json(jwt_inspector, [f"{h}.{p}."])
        self.assertTrue(any(f.startswith("CRITICAL") for f in record["flags"]))
        self.assertEqual(record["signature_bits"], 0)

    def test_no_expiry_flagged(self):
        token = make_hs256_token({"sub": "alice"}, "s3cret", include_exp=False)
        _, record = run_json(jwt_inspector, [token])
        self.assertTrue(any("never expires" in f for f in record["flags"]))

    def test_non_jwt_rejected(self):
        with self.assertRaises(SystemExit):
            jwt_inspector.main(["not-a-jwt"])


class TestJwtTester(unittest.TestCase):
    SECRET = "lab-secret-123"

    def test_none_attack_strips_signature(self):
        token = make_hs256_token({"sub": "victim"}, self.SECRET)
        rc, result = run_json(jwt_tester, ["none", "--token", token])
        self.assertEqual(rc, 0)
        forged = result["forged_token"]
        header = json.loads(base64.urlsafe_b64decode(forged.split(".")[0] + "=="))
        self.assertEqual(header["alg"], "none")
        self.assertTrue(forged.endswith("."))
        # the forged payload is unchanged
        payload = json.loads(base64.urlsafe_b64decode(forged.split(".")[1] + "=="))
        self.assertEqual(payload["sub"], "victim")

    def test_craft_and_verify_roundtrip(self):
        rc, result = run_json(jwt_tester, ["craft", "--alg", "HS256", "--secret", "k",
                                           '--claims', '{"sub":"admin","role":"root"}'])
        self.assertEqual(rc, 0)
        token = result["forged_token"]
        # independently verify the craft output
        h, p, s = token.split(".")
        expected = hmac.new(b"k", f"{h}.{p}".encode(), hashlib.sha256).digest()
        self.assertEqual(base64.urlsafe_b64decode(s + "=="), expected)
        self.assertEqual(json.loads(base64.urlsafe_b64decode(p + "=="))["role"], "root")

    def test_craft_none_needs_no_secret(self):
        rc, result = run_json(jwt_tester, ["craft", "--alg", "none", '--claims', '{"sub":"x"}'])
        self.assertTrue(result["forged_token"].endswith("."))

    def test_weak_secret_found(self):
        token = make_hs256_token({"sub": "lab"}, self.SECRET)
        with tempfile.TemporaryDirectory() as tmp:
            wl = Path(tmp) / "secrets.txt"
            wl.write_text("password\n123456\nletmein\n" + self.SECRET + "\nqwerty\n")
            rc, result = run_json(jwt_tester, ["weak-secret", "--token", token, "--wordlist", str(wl)])
        self.assertEqual(rc, 0)
        self.assertTrue(result["found"])
        self.assertEqual(result["secret"], self.SECRET)

    def test_weak_secret_not_found(self):
        token = make_hs256_token({"sub": "lab"}, "unguessable-XYZ")
        with tempfile.TemporaryDirectory() as tmp:
            wl = Path(tmp) / "secrets.txt"
            wl.write_text("password\n123456\n")
            rc, result = run_json(jwt_tester, ["weak-secret", "--token", token, "--wordlist", str(wl)])
        self.assertFalse(result["found"])

    def test_key_confusion_forgeries_verify_with_key_material(self):
        # make an RS256 token with a real key, then forge HS256 variants
        private = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        pub = private.public_key()
        pub_pem = pub.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)
        header = b64u(b'{"alg":"RS256","typ":"JWT"}')
        payload = b64u(b'{"sub":"victim"}')
        sig = private.sign(f"{header}.{payload}".encode(), __import__(
            "cryptography").hazmat.primitives.asymmetric.padding.PKCS1v15(),
            __import__("cryptography").hazmat.primitives.hashes.SHA256())
        token = f"{header}.{payload}.{b64u(sig)}"

        with tempfile.TemporaryDirectory() as tmp:
            keyfile = Path(tmp) / "app.pub.pem"
            keyfile.write_bytes(pub_pem)
            rc, result = run_json(jwt_tester, ["key-confusion", "--token", token,
                                               "--pub-key", str(keyfile)])
        self.assertEqual(rc, 0)
        forging_input = f"{result['forged_tokens']['pem-file-bytes'].split('.')[0]}." \
                        f"{result['forged_tokens']['pem-file-bytes'].split('.')[1]}".encode()
        self.assertTrue(result["forged_tokens"]["pem-file-bytes"].split(".")[0].startswith("eyJ"))
        # each forged variant must be a valid HMAC under its key material
        for name, forged in result["forged_tokens"].items():
            h, p, s = forged.split(".")
            key_material = pub_pem if name == "pem-file-bytes" else pub.public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            expected = hmac.new(key_material, f"{h}.{p}".encode(), hashlib.sha256).digest()
            self.assertEqual(base64.urlsafe_b64decode(s + "=="), expected, name)


class TestDigitalSignature(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        prefix = Path(cls._tmp.name) / "rsa"
        rc, _ = run_json(keypair, ["--algo", "rsa2048", "--out-prefix", str(prefix)])
        assert rc == 0
        cls.priv, cls.pub = Path(str(prefix) + ".priv.pem"), Path(str(prefix) + ".pub.pem")

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_sign_verify_text(self):
        rc, record = run_json(digital_signature, ["sign", "--key", str(self.priv), "--text", "hello pss"])
        self.assertEqual(rc, 0)
        self.assertEqual(record["scheme"], "RSA-PSS (SHA-256, MGF1)")
        rc, verdict = run_json(digital_signature, ["verify", "--pub", str(self.pub),
                                                   "--sig", record["signature_hex"], "--text", "hello pss"])
        self.assertEqual(rc, 0)
        self.assertTrue(verdict["valid"])

    def test_pss_is_probabilistic(self):
        _, s1 = run_json(digital_signature, ["sign", "--key", str(self.priv), "--text", "m"])
        _, s2 = run_json(digital_signature, ["sign", "--key", str(self.priv), "--text", "m"])
        self.assertNotEqual(s1["signature_hex"], s2["signature_hex"])

    def test_tampered_message_fails(self):
        _, sig = run_json(digital_signature, ["sign", "--key", str(self.priv), "--text", "original"])
        rc, _ = run_json(digital_signature, ["verify", "--pub", str(self.pub),
                                             "--sig", sig["signature_hex"], "--text", "tampered"])
        self.assertEqual(rc, 1)

    def test_sig_file_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            sigfile = Path(tmp) / "m.sig"
            src = Path(tmp) / "m.bin"
            src.write_bytes(b"\x00\x01binary payload")
            rc, _ = run_json(digital_signature, ["sign", "--key", str(self.priv),
                                                 "--file", str(src), "--out", str(sigfile)])
            self.assertEqual(rc, 0)
            rc, verdict = run_json(digital_signature, ["verify", "--pub", str(self.pub),
                                                       "--sig-file", str(sigfile), "--file", str(src)])
            self.assertEqual(rc, 0)
            self.assertTrue(verdict["valid"])


class TestSignatureVerifier(unittest.TestCase):
    def test_auto_detects_rsa_pss(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "k"
            run_json(keypair, ["--algo", "rsa2048", "--out-prefix", str(prefix)])
            _, sig = run_json(digital_signature, ["sign", "--key", str(prefix) + ".priv.pem",
                                                  "--text", "cross-tool check"])
            rc, verdict = run_json(signature_verifier, ["--pub", str(prefix) + ".pub.pem",
                                                        "--sig", sig["signature_hex"], "--text",
                                                        "cross-tool check"])
            self.assertEqual(rc, 0)
            self.assertEqual(verdict["scheme"], "RSA")
            self.assertTrue(verdict["valid"])

    def test_auto_detects_ed25519(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "e"
            run_json(ed25519, ["keygen", "--out-prefix", str(prefix)])
            _, sig = run_json(ed25519, ["sign", "--key", str(prefix) + ".priv.pem", "--text", "hi"])
            rc, verdict = run_json(signature_verifier, ["--pub", str(prefix) + ".pub.pem",
                                                        "--sig", sig["signature_hex"], "--text", "hi"])
            self.assertEqual(rc, 0)
            self.assertEqual(verdict["scheme"], "Ed25519")

    def test_wrong_message_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "k"
            run_json(keypair, ["--algo", "ed25519", "--out-prefix", str(prefix)])
            _, sig = run_json(ed25519, ["sign", "--key", str(prefix) + ".priv.pem", "--text", "a"])
            rc, _ = run_json(signature_verifier, ["--pub", str(prefix) + ".pub.pem",
                                                  "--sig", sig["signature_hex"], "--text", "b"])
            self.assertEqual(rc, 1)

    def test_raw_binary_signature_file(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        with tempfile.TemporaryDirectory() as tmp:
            priv = Ed25519PrivateKey.generate()
            pub_pem = priv.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            pubfile, sigfile = Path(tmp) / "k.pub.pem", Path(tmp) / "k.sig"
            pubfile.write_bytes(pub_pem)
            sigfile.write_bytes(priv.sign(b"raw bytes message"))
            rc, _ = run_json(signature_verifier, ["--pub", str(pubfile), "--sig-file", str(sigfile),
                                                  "--raw", "--text", "raw bytes message"])
            self.assertEqual(rc, 0)


class TestIntegrity(unittest.TestCase):
    def test_baseline_check_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "site"
            (root / "sub").mkdir(parents=True)
            (root / "a.txt").write_text("alpha")
            (root / "sub" / "b.txt").write_text("beta")
            rc, _ = run_json(integrity, ["baseline", "--root", str(root)])
            self.assertEqual(rc, 0)
            manifest = Path(str(root) + ".manifest.json")
            self.assertTrue(manifest.is_file())
            rc, record = run_json(integrity, ["check", "--root", str(root), "--manifest", str(manifest)])
            self.assertEqual(rc, 0)
            self.assertEqual(record["modified"] + record["added"] + record["removed"], 0)

    def test_detects_modifications(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "site"
            root.mkdir()
            (root / "a.txt").write_text("v1")
            (root / "old.txt").write_text("gone soon")
            run_json(integrity, ["baseline", "--root", str(root)])
            time.sleep(0.01)
            (root / "a.txt").write_text("v2 — tampered")   # modified
            (root / "new.txt").write_text("planted")        # added
            (root / "old.txt").unlink()                     # removed
            rc, record = run_json(integrity, ["check", "--root", str(root)])
            self.assertEqual(rc, 1)
            statuses = {c["path"]: c["status"] for c in record["changes"]}
            self.assertEqual(statuses["a.txt"], "modified")
            self.assertEqual(statuses["new.txt"], "added")
            self.assertEqual(statuses["old.txt"], "removed")

    def test_refuses_overwrite_without_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run_json(integrity, ["baseline", "--root", str(root)])
            with self.assertRaises(SystemExit):
                integrity.main(["baseline", "--root", str(root)])

    def test_algo_choice_respected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "x").write_bytes(b"data")
            run_json(integrity, ["baseline", "--root", str(root), "--algo", "blake2b"])
            manifest = json.loads((Path(str(root) + ".manifest.json")).read_text())
            self.assertEqual(manifest["algo"], "blake2b")


if __name__ == "__main__":
    unittest.main()
