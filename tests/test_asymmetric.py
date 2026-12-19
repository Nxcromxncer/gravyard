import argparse
import io
import json
import math
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.cli import common_flags
from crypto.asymmetric import diffie_hellman, ed25519, keypair, rsa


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


class TestRsa(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, keys = run_json(rsa, ["keygen", "--bits", "96"])
        cls.keys = {k: int(v) for k, v in keys.items() if k in ("p", "q", "n", "e", "d", "phi")}

    def test_keygen_math(self):
        k = self.keys
        self.assertEqual(k["p"] * k["q"], k["n"])
        self.assertEqual((k["p"] - 1) * (k["q"] - 1), k["phi"])
        self.assertEqual(k["e"] * k["d"] % k["phi"], 1)
        self.assertEqual(k["e"], 65537)

    def test_number_roundtrip(self):
        m = 12345678
        _, enc = run_json(rsa, ["encrypt", "--n", str(self.keys["n"]),
                                "--e", str(self.keys["e"]), "--number", str(m)])
        c = int(enc["ciphertext"])
        _, dec = run_json(rsa, ["decrypt", "--n", str(self.keys["n"]),
                                "--d", str(self.keys["d"]), "--cipher", str(c)])
        self.assertEqual(int(dec["plaintext_int"]), m)

    def test_text_roundtrip(self):
        _, enc = run_json(rsa, ["encrypt", "--n", str(self.keys["n"]), "--text", "hi rsa"])
        _, dec = run_json(rsa, ["decrypt", "--n", str(self.keys["n"]), "--d", str(self.keys["d"]),
                                "--cipher", enc["ciphertext"], "--as-text"])
        self.assertEqual(dec["plaintext_text"], "hi rsa")

    def test_text_too_big_for_key_rejected(self):
        with self.assertRaises(SystemExit):
            rsa.main(["encrypt", "--n", str(self.keys["n"]), "--text", "this message is far too long"])

    def test_factor_recovers_primes(self):
        _, result = run_json(rsa, ["factor", "--n", str(self.keys["n"])])
        p, q = int(result["p"]), int(result["q"])
        self.assertEqual({p, q}, {self.keys["p"], self.keys["q"]})

    def test_factor_known_vector(self):
        _, result = run_json(rsa, ["factor", "--n", "3233"])
        self.assertEqual({int(result["p"]), int(result["q"])}, {53, 61})

    def test_bits_range_enforced(self):
        with self.assertRaises(SystemExit):
            rsa.main(["keygen", "--bits", "8"])
        with self.assertRaises(SystemExit):
            rsa.main(["keygen", "--bits", "4096"])


class TestDiffieHellman(unittest.TestCase):
    def test_demo_exchanges_and_agrees(self):
        rc, record = run_json(diffie_hellman, ["demo", "--bits", "32", "--seed", "7"])
        self.assertEqual(rc, 0)
        self.assertTrue(record["both_sides_agree"])
        p, g = int(record["p"]), int(record["g"])
        a, b = int(record["alice_private"]), int(record["bob_private"])
        # recompute the exchange independently
        self.assertEqual(int(record["alice_public"]), pow(g, a, p))
        self.assertEqual(int(record["shared_secret"]), pow(int(record["bob_public"]), a, p))
        # same seed → same run
        _, again = run_json(diffie_hellman, ["demo", "--bits", "32", "--seed", "7"])
        self.assertEqual(record["p"], again["p"])
        self.assertEqual(record["shared_secret"], again["shared_secret"])

    def test_pub_and_secret_manual(self):
        p, g, x, y = 2147483647, 2, 12345, 67890
        _, alice = run_json(diffie_hellman, ["pub", "--p", str(p), "--g", str(g), "--priv", str(x)])
        _, bob = run_json(diffie_hellman, ["pub", "--p", str(p), "--g", str(g), "--priv", str(y)])
        _, s1 = run_json(diffie_hellman, ["secret", "--p", str(p), "--priv", str(x),
                                          "--peer-pub", bob["public_key"]])
        _, s2 = run_json(diffie_hellman, ["secret", "--p", str(p), "--priv", str(y),
                                          "--peer-pub", alice["public_key"]])
        self.assertEqual(s1["shared_secret"], s2["shared_secret"])
        self.assertEqual(int(s1["shared_secret"]), pow(g, x * y, p))

    def test_attack_breaks_toy_parameters(self):
        p, g = 2147483647, 2
        x = 987654321
        pub = pow(g, x, p)
        _, result = run_json(diffie_hellman, ["attack", "--p", str(p), "--g", str(g), "--pub", str(pub)])
        # the recovered exponent need not equal x exactly — g may have order
        # smaller than p-1, so x is only unique mod ord(g); any exponent with
        # g^x' = pub derives the same shared secrets and breaks the scheme
        self.assertEqual(result["verification"], "g^x mod p matches")
        self.assertEqual(pow(g, int(result["private_key"]), p), pub)
        self.assertGreater(int(result["bsgs_steps"].replace(",", "")), 0)

    def test_attack_refuses_realistic_sizes(self):
        # 64-bit p: sqrt = 2^32 BSGS steps — far beyond the demo cap
        p = (1 << 61) - 1  # a Mersenne prime, 61 bits
        pub = pow(2, 12345, p)
        with self.assertRaises(SystemExit):
            diffie_hellman.main(["attack", "--p", str(p), "--g", "2", "--pub", str(pub)])

    def test_rejects_non_prime_modulus(self):
        with self.assertRaises(SystemExit):
            diffie_hellman.main(["pub", "--p", "100", "--g", "2", "--priv", "3"])


class TestEd25519(unittest.TestCase):
    MESSAGE = "sign this exact payload"

    def _keygen(self, prefix: Path):
        rc, record = run_json(ed25519, ["keygen", "--out-prefix", str(prefix)])
        self.assertEqual(rc, 0)
        return record

    def test_keygen_files_and_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "k"
            record = self._keygen(prefix)
            priv, pub = Path(str(prefix) + ".priv.pem"), Path(str(prefix) + ".pub.pem")
            self.assertTrue(priv.is_file() and pub.is_file())
            self.assertEqual(priv.stat().st_mode & 0o777, 0o600)
            self.assertEqual(record["public_key_hex"], record.get("public_key_hex"))

    def test_sign_verify_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "k"
            self._keygen(prefix)
            _, sig = run_json(ed25519, ["sign", "--key", str(prefix) + ".priv.pem",
                                        "--text", self.MESSAGE])
            self.assertEqual(len(bytes.fromhex(sig["signature_hex"])), 64)
            rc, _ = run_json(ed25519, ["verify", "--pub", str(prefix) + ".pub.pem",
                                       "--sig", sig["signature_hex"], "--text", self.MESSAGE])
            self.assertEqual(rc, 0)

    def test_tampered_message_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "k"
            self._keygen(prefix)
            _, sig = run_json(ed25519, ["sign", "--key", str(prefix) + ".priv.pem",
                                        "--text", self.MESSAGE])
            rc, _ = run_json(ed25519, ["verify", "--pub", str(prefix) + ".pub.pem",
                                       "--sig", sig["signature_hex"], "--text", self.MESSAGE + "X"])
            self.assertEqual(rc, 1)

    def test_bad_signature_length_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "k"
            self._keygen(prefix)
            with self.assertRaises(SystemExit):
                ed25519.main(["verify", "--pub", str(prefix) + ".pub.pem",
                              "--sig", "aabb", "--text", "x"])

    def test_x25519_demo(self):
        rc, record = run_json(ed25519, ["x25519"])
        self.assertEqual(rc, 0)
        self.assertTrue(record["both_sides_agree"])
        self.assertNotEqual(record["alice_public_hex"], record["bob_public_hex"])


class TestKeypair(unittest.TestCase):
    def test_ed25519_pem_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "sign"
            rc, record = run_json(keypair, ["--algo", "ed25519", "--out-prefix", str(prefix), "--show-pub"])
            self.assertEqual(rc, 0)
            priv = serialization.load_pem_private_key(Path(str(prefix) + ".priv.pem").read_bytes(), None)
            pub = serialization.load_pem_public_key(Path(str(prefix) + ".pub.pem").read_bytes())
            self.assertIsInstance(priv, Ed25519PrivateKey)
            self.assertEqual(priv.public_key().public_bytes_raw(), pub.public_bytes_raw())
            self.assertEqual(record["public_key_hex"], pub.public_bytes_raw().hex())
            self.assertEqual(Path(str(prefix) + ".priv.pem").stat().st_mode & 0o777, 0o600)

    def test_rsa2048_keypair(self):
        from cryptography.hazmat.primitives.asymmetric import rsa as _rsa

        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "rsa"
            rc, record = run_json(keypair, ["--algo", "rsa2048", "--out-prefix", str(prefix)])
            self.assertEqual(rc, 0)
            loaded = serialization.load_pem_private_key(
                Path(str(prefix) + ".priv.pem").read_bytes(), None)
            self.assertIsInstance(loaded, _rsa.RSAPrivateKey)
            self.assertEqual(loaded.key_size, 2048)
            self.assertEqual(record["algorithm"], "rsa2048")

    def test_out_prefix_collision_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "k"
            run_json(keypair, ["--algo", "ed25519", "--out-prefix", str(prefix)])
            with self.assertRaises(SystemExit):
                keypair.main(["--algo", "ed25519", "--out-prefix", str(prefix)])


if __name__ == "__main__":
    unittest.main()
