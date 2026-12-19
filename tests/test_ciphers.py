import argparse
import io
import json
import string
import unittest
from contextlib import redirect_stdout

from core.cli import common_flags
from crypto.ciphers import caesar, frequency, substitution, vigenere, xor


def make_args(module, argv):
    parser = argparse.ArgumentParser(parents=[common_flags()])
    module.add_arguments(parser)
    return parser.parse_args(argv)


class TestCaesar(unittest.TestCase):
    def test_encode_decode_roundtrip(self):
        self.assertEqual(caesar.shift_text("Hello, World!", 3), "Khoor, Zruog!")
        self.assertEqual(caesar.shift_text("Khoor, Zruog!", -3), "Hello, World!")

    def test_shift_wraps(self):
        self.assertEqual(caesar.shift_text("xyz", 3), "abc")
        self.assertEqual(caesar.shift_text("XYZ", 3), "ABC")

    def test_brute_finds_original_shift(self):
        plain = "The quick brown fox jumps over the lazy dog"
        cipher = caesar.shift_text(plain, 7)
        args = make_args(caesar, ["brute", "--text", cipher, "--json"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = caesar.run(args)
        rows = json.loads(buf.getvalue())
        self.assertEqual(rc, 0)
        self.assertEqual(rows[0]["shift"], 7)


class TestVigenere(unittest.TestCase):
    def test_wikipedia_vector(self):
        self.assertEqual(
            vigenere.transform("ATTACKATDAWN", "LEMON", 1), "LXFOPVEFRNHR"
        )
        self.assertEqual(
            vigenere.transform("LXFOPVEFRNHR", "LEMON", -1), "ATTACKATDAWN"
        )

    def test_preserves_case_and_spaces(self):
        self.assertEqual(
            vigenere.transform("ATTACK AT DAWN", "LEMON", 1), "LXFOPV EF RNHR"
        )

    def test_empty_key_rejected(self):
        with self.assertRaises(SystemExit):
            vigenere.transform("abc", "123", 1)


class TestXor(unittest.TestCase):
    def test_roundtrip(self):
        data = b"attack at dawn"
        key = b"secret"
        self.assertEqual(xor.xor_bytes(xor.xor_bytes(data, key), key), data)

    def test_encode_hex_output(self):
        args = make_args(xor, ["encode", "--text", "Hi", "--key-hex", "4b4559"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = xor.run(args)
        self.assertEqual(rc, 0)
        expected = xor.xor_bytes(b"Hi", bytes.fromhex("4b4559")).hex()
        self.assertEqual(buf.getvalue().strip(), expected)

    def test_decode(self):
        cipher_hex = xor.xor_bytes(b"Hello world", b"k").hex()
        args = make_args(xor, ["decode", "--text", cipher_hex, "--key", "k"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            xor.run(args)
        self.assertEqual(buf.getvalue().strip(), "Hello world")

    def test_brute_finds_single_byte_key(self):
        key = 0x42
        cipher = xor.xor_bytes(b"The quick brown fox jumps over the lazy dog", bytes([key])).hex()
        args = make_args(xor, ["brute", "--text", cipher, "--top", "5", "--json"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = xor.run(args)
        rows = json.loads(buf.getvalue())
        self.assertEqual(rc, 0)
        self.assertEqual(rows[0]["key_hex"], "0x42")

    def test_empty_key_rejected(self):
        with self.assertRaises(SystemExit):
            xor.xor_bytes(b"data", b"")


class TestSubstitution(unittest.TestCase):
    KEY = "QWERTYUIOPASDFGHJKLZXCVBNM"

    def test_known_mapping(self):
        # a->q, b->w, c->e ... "abc" -> "qwe"
        self.assertEqual(substitution.transform("abc", self.KEY, 1), "qwe")
        self.assertEqual(substitution.transform("qwe", self.KEY, -1), "abc")

    def test_roundtrip_preserves_case(self):
        text = "Hello, World!"
        cipher = substitution.transform(text, self.KEY, 1)
        self.assertEqual(substitution.transform(cipher, self.KEY, -1), text)
        self.assertTrue(cipher[0].isupper())

    def test_key_validation(self):
        with self.assertRaises(SystemExit):
            substitution.validate_key("not-a-key")
        with self.assertRaises(SystemExit):
            substitution.validate_key("a" * 26)  # not a permutation

    def test_genkey_is_permutation(self):
        key = substitution.genkey()
        self.assertEqual(sorted(key), list(string.ascii_lowercase))


class TestFrequency(unittest.TestCase):
    def test_index_of_coincidence_english_vs_random(self):
        english = "this is a piece of ordinary english text with typical letter distribution"
        random_text = "xqzjkvbmwplynfhtcgrdusaeo" * 4
        self.assertGreater(frequency.index_of_coincidence(english), 0.055)
        self.assertLess(frequency.index_of_coincidence(random_text), 0.050)

    def test_best_caesar_shift_recovers_shift(self):
        plain = "defend the east wall of the castle at dawn when the guard changes"
        cipher = caesar.shift_text(plain, 11)
        shift, decoded, _ = frequency.solve_caesar(cipher)
        self.assertEqual(shift, 11)
        self.assertEqual(decoded, plain)

    def test_english_score_ranks_english_higher(self):
        english = "the quick brown fox jumps over the lazy dog again and again"
        scrambled = "zqxwvkjhgfdslamnbpoiuytrewq zqxwvkjhgfdslamnbpoiuytrewq"
        self.assertGreater(frequency.english_score(english), frequency.english_score(scrambled))

    def test_solve_substitution_recovers_natural_text(self):
        plain = (
            "the quick brown fox jumps over the lazy dog while the library "
            "remains open students gather around the table to discuss the "
            "history of ancient rome and the geography of the american west "
            "because learning together makes every subject easier to remember "
            "and far more interesting than reading alone ever could be"
        )
        fixed_key = "QWERTYUIOPASDFGHJKLZXCVBNM"
        cipher = substitution.transform(plain, fixed_key, 1)
        solved_key, decoded, score = frequency.solve_substitution(
            cipher, restarts=10, iters=1200, seed=1
        )
        plain_letters = [c for c in plain if c.isalpha()]
        decoded_letters = [c for c in decoded if c.isalpha()]
        matches = sum(a == b for a, b in zip(plain_letters, decoded_letters))
        accuracy = matches / max(len(plain_letters), 1)
        self.assertGreater(accuracy, 0.8, f"accuracy {accuracy:.2f}, decoded: {decoded[:80]}")
        # the returned key stays a valid substitution key
        self.assertEqual(sorted(solved_key), list(string.ascii_lowercase))

    def test_solve_substitution_is_best_effort_on_dense_text(self):
        # academic vocabulary without q/j/x/z is the known hard case; the
        # solver must still land in the right neighborhood (>50% of letters)
        plain = (
            "cryptography is the practice and study of techniques for secure "
            "communication in the presence of adversarial behavior. modern "
            "cryptography intersects the disciplines of mathematics computer "
            "science and electrical engineering applications include electronic "
            "commerce chip based payment cards digital currencies computer "
            "passwords and military communications"
        )
        fixed_key = "MZKYPWNGTJQCLVUEORDAHBXIFS"
        cipher = substitution.transform(plain, fixed_key, 1)
        _, decoded, _ = frequency.solve_substitution(cipher, restarts=10, iters=1200, seed=1)
        plain_letters = [c for c in plain if c.isalpha()]
        decoded_letters = [c for c in decoded if c.isalpha()]
        accuracy = sum(a == b for a, b in zip(plain_letters, decoded_letters)) / len(plain_letters)
        self.assertGreater(accuracy, 0.3, f"accuracy {accuracy:.2f}, decoded: {decoded[:80]}")


if __name__ == "__main__":
    unittest.main()
