#!/usr/bin/env python3
"""English frequency analysis for classical ciphers.

The analysis engine behind the cipher suite and a tool in its own right:

- letter frequency table vs standard English percentages
- index of coincidence — tells monoalphabetic (~0.066) from polyalphabetic
  or random text (~0.038)
- chi-squared scoring against English unigrams → exact Caesar auto-solve
- bigram log-likelihood hill-climbing → best-effort substitution auto-solve

Examples:
    gravyard crypto freq analyze --text "fqjmdw ..."
    gravyard crypto freq solve-caesar --text "khoor zruog"
    gravyard crypto freq solve-substitution --text "..." --restarts 20
"""
from __future__ import annotations

import argparse
import collections
import json
import math
import random
import string
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.input import resolve_text
from core.output import fail, note, render_record, render_rows, success

ALPHABET = string.ascii_lowercase

# Standard English letter frequencies (percent of letters in running text).
ENGLISH_FREQ = {
    "a": 8.167, "b": 1.492, "c": 2.782, "d": 4.253, "e": 12.702, "f": 2.228,
    "g": 2.015, "h": 6.094, "i": 6.966, "j": 0.153, "k": 0.772, "l": 4.025,
    "m": 2.406, "n": 6.749, "o": 7.507, "p": 1.929, "q": 0.095, "r": 5.987,
    "s": 6.327, "t": 9.056, "u": 2.758, "v": 0.978, "w": 2.360, "x": 0.150,
    "y": 1.974, "z": 0.074,
}

# Most common English bigrams (percent of bigrams, standard table) — the
# scoring corpus for the substitution solver; no external corpus file needed.
ENGLISH_BIGRAMS = {
    "th": 3.56, "he": 3.07, "in": 2.43, "er": 2.05, "an": 1.99, "re": 1.85,
    "on": 1.76, "at": 1.49, "en": 1.45, "nd": 1.35, "ti": 1.34, "es": 1.34,
    "or": 1.28, "te": 1.20, "of": 1.17, "ed": 1.17, "is": 1.13, "it": 1.12,
    "al": 1.09, "ar": 1.07, "st": 1.05, "to": 1.04, "nt": 1.04, "ng": 0.95,
    "se": 0.93, "ha": 0.93, "as": 0.87, "ou": 0.87, "io": 0.83, "le": 0.83,
    "ve": 0.83, "co": 0.79, "me": 0.79, "de": 0.76, "hi": 0.76, "ri": 0.73,
    "ro": 0.73, "ic": 0.70, "ne": 0.69, "ea": 0.69, "ra": 0.69, "ce": 0.65,
    "li": 0.62, "ch": 0.60, "ll": 0.58, "be": 0.58, "ma": 0.57, "si": 0.55,
    "om": 0.55, "ur": 0.54, "ca": 0.53, "el": 0.53, "ta": 0.53, "la": 0.53,
    "ns": 0.51, "di": 0.50, "fo": 0.50, "ho": 0.46, "pe": 0.46, "ec": 0.45,
    "pr": 0.45, "no": 0.44, "ct": 0.44, "us": 0.43, "ac": 0.43, "ot": 0.42,
    "il": 0.42, "tr": 0.42, "ly": 0.42, "nc": 0.41, "et": 0.41, "ut": 0.40,
    "ss": 0.40, "so": 0.40, "rs": 0.40, "un": 0.40, "lo": 0.39, "wa": 0.39,
    "ge": 0.39, "ie": 0.38, "wh": 0.38, "ee": 0.38, "wi": 0.37, "em": 0.37,
    "ad": 0.36, "ol": 0.36, "rt": 0.36, "po": 0.36, "we": 0.36, "na": 0.35,
    "ul": 0.35, "ni": 0.34, "ts": 0.34, "mo": 0.34, "ow": 0.33, "pa": 0.32,
    "im": 0.32, "mi": 0.32, "ai": 0.31, "sh": 0.31, "ir": 0.31, "su": 0.31,
    "id": 0.30, "os": 0.30, "iv": 0.30, "ia": 0.30, "am": 0.29, "fi": 0.29,
    "ci": 0.29, "vi": 0.28, "pl": 0.28, "ig": 0.28, "tu": 0.27, "ev": 0.27,
    "ld": 0.27, "ry": 0.27, "mp": 0.26, "fe": 0.26, "bl": 0.25, "ab": 0.25,
    "gh": 0.24, "ty": 0.24, "op": 0.24, "wo": 0.24, "sa": 0.24, "ay": 0.24,
    "ex": 0.24, "ke": 0.23, "fr": 0.23, "oo": 0.23, "av": 0.23, "ag": 0.22,
    "if": 0.22, "ap": 0.22, "gr": 0.22, "od": 0.22, "bo": 0.22, "sp": 0.21,
    "ff": 0.21, "up": 0.21, "ef": 0.20, "rm": 0.20,
}

_BIGRAM_LOG = {bg: math.log10(f / 100.0) for bg, f in ENGLISH_BIGRAMS.items()}
_UNIGRAM_LOG = {ch: math.log10(f / 100.0) for ch, f in ENGLISH_FREQ.items()}

# Bigrams absent from the table are not impossible — assign them the residual
# probability mass spread evenly over the unlisted bigrams, so a decoding that
# maps ciphertext onto untabled (but ordinary) bigrams isn't crushed.
_TABLE_COVERAGE = sum(ENGLISH_BIGRAMS.values())
_UNSEEN_LOG = math.log10(
    max(1e-4, (100.0 - _TABLE_COVERAGE) / (676 - len(ENGLISH_BIGRAMS))) / 100.0
)


def letters_only(text: str) -> str:
    return "".join(ch for ch in text.lower() if "a" <= ch <= "z")


def letter_counts(text: str) -> dict[str, int]:
    counts = dict.fromkeys(ALPHABET, 0)
    for ch in letters_only(text):
        counts[ch] += 1
    return counts


def index_of_coincidence(text: str) -> float:
    """IC of the text: English ~0.066, uniform random ~0.038."""
    counts = letter_counts(text)
    n = sum(counts.values())
    if n < 2:
        return 0.0
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def chi2_for_shift(counts: dict[str, int], shift: int, n: int) -> float:
    """Chi-squared divergence from English of the text decoded by `shift`.

    Caesar decoding by `shift` relabels letters, so the observed frequency of
    plaintext letter i is the ciphertext frequency of letter (i + shift).
    """
    if n == 0:
        return float("inf")
    chi = 0.0
    for i, letter in enumerate(ALPHABET):
        observed = counts[ALPHABET[(i + shift) % 26]] / n * 100.0
        expected = ENGLISH_FREQ[letter]
        chi += (observed - expected) ** 2 / expected
    return chi


def best_caesar_shift(text: str) -> int:
    counts = letter_counts(text)
    n = sum(counts.values())
    if n == 0:
        return 0
    return min(range(26), key=lambda s: chi2_for_shift(counts, s, n))


def english_score(text: str) -> float:
    """Per-letter English-likeness; -inf for letter-less text (never rank
    punctuation-only decodings above real English)."""
    counts = letter_counts(text)
    n = sum(counts.values())
    if n == 0:
        return float("-inf")
    return -chi2_for_shift(counts, 0, n) / n


# Character-level model over all bytes (letters + space + other): raw decodings
# (single-byte XOR etc.) live or die on their spaces, which letters-only
# scoring throws away. Prose is ~80% letters, ~18% space, ~2% other.
_LETTER_SHARE = 0.80
_SPACE_PCT = 18.0
_OTHER_PCT = 2.0


def english_char_score(text: str) -> float:
    """Per-character English-likeness over letters + space + other classes;
    -inf for empty text."""
    if not text:
        return float("-inf")
    observed: dict[str, int] = {" ": 0, "other": 0}
    for ch in text.lower():
        if "a" <= ch <= "z":
            observed[ch] = observed.get(ch, 0) + 1
        elif ch == " ":
            observed[" "] += 1
        else:
            observed["other"] += 1
    n = len(text)
    chi = 0.0
    for ch, pct in ENGLISH_FREQ.items():
        expected = pct * _LETTER_SHARE
        got = observed.get(ch, 0) / n * 100.0
        chi += (got - expected) ** 2 / expected
    for key, expected in ((" ", _SPACE_PCT), ("other", _OTHER_PCT)):
        got = observed[key] / n * 100.0
        chi += (got - expected) ** 2 / expected
    return -chi / n


def _shift_text(text: str, k: int) -> str:
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + k) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + k) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def solve_caesar(text: str) -> tuple[int, str, float]:
    """Return (shift, decoded_text, chi2) using exact chi-squared fitting."""
    counts = letter_counts(text)
    n = sum(counts.values())
    if n == 0:
        return 0, text, float("inf")
    shift = best_caesar_shift(text)
    return shift, _shift_text(text, -shift), chi2_for_shift(counts, shift, n)


def _fitness(decoder: dict[str, str], bigrams: collections.Counter, letters: collections.Counter) -> float:
    """Log-likelihood of the decoded text under the embedded English tables.

    bigrams/letters are counts over the *ciphertext*; only the mapping changes
    during hill-climbing, so scoring costs O(distinct n-grams), not O(len).
    """
    score = 0.0
    for (c1, c2), n in bigrams.items():
        score += n * _BIGRAM_LOG.get(decoder.get(c1, c1) + decoder.get(c2, c2), _UNSEEN_LOG)
    for c, n in letters.items():
        score += n * 0.5 * _UNIGRAM_LOG.get(decoder.get(c, c), _UNSEEN_LOG)
    return score


def _decoder_to_key(decoder: dict[str, str]) -> str:
    plain_to_cipher = {p: c for c, p in decoder.items()}
    return "".join(plain_to_cipher[p] for p in ALPHABET)


def solve_substitution(
    text: str, restarts: int = 10, iters: int = 1200, seed: int | None = 0
) -> tuple[str, str, float]:
    """Best-effort monoalphabetic solve via annealing on bigram scores.

    Works best on 150+ letters of general prose; vocabulary-dense text (few
    common words, no q/j/x/z) may only be partially solved — always
    sanity-check the result by eye.
    Returns (key, decoded_text, score) where key[i] is the cipher letter for
    plaintext letter chr(97+i) — the same key format `substitution` uses.
    """
    rng = random.Random(seed)
    cipher_bigrams = collections.Counter(
        zip(letters_only(text), letters_only(text)[1:])
    )
    cipher_letters = collections.Counter(letters_only(text))
    alphabet_list = list(ALPHABET)

    # frequency-matched seed: most common cipher letters map onto the most
    # common English letters; cipher letters absent from the text take the
    # rarest English letters (keeps the mapping a full bijection)
    eng_order = [ch for ch, _ in sorted(ENGLISH_FREQ.items(), key=lambda kv: -kv[1])]
    cipher_order = [ch for ch, _ in cipher_letters.most_common()]
    used = set(eng_order[: len(cipher_order)])
    leftover = [ch for ch in ALPHABET if ch not in used]
    freq_decoder = dict(zip(cipher_order, eng_order))
    for ch in (c for c in ALPHABET if c not in cipher_order):
        freq_decoder[ch] = leftover.pop()

    best_key, best_score, best_decoder = None, float("-inf"), None
    for attempt in range(max(1, restarts)):
        decoder = dict(freq_decoder) if attempt == 0 else dict(zip(ALPHABET, rng.sample(ALPHABET, 26)))
        score = _fitness(decoder, cipher_bigrams, cipher_letters)
        # simulated annealing: geometric cooling escapes the local optima that
        # plain hill-climbing gets stuck in on rare-letter swaps
        t_start, t_end = 8.0, 0.05
        for step in range(max(1, iters)):
            temp = t_start * (t_end / t_start) ** (step / max(1, iters))
            a, b = rng.sample(alphabet_list, 2)
            decoder[a], decoder[b] = decoder[b], decoder[a]
            new = _fitness(decoder, cipher_bigrams, cipher_letters)
            delta = new - score
            if delta >= 0 or rng.random() < math.exp(delta / temp):
                score = new
            else:
                decoder[a], decoder[b] = decoder[b], decoder[a]
        # greedy polish: exhaustive pairwise-swap sweep until stable
        improved = True
        while improved:
            improved = False
            for i in range(26):
                for j in range(i + 1, 26):
                    a, b = alphabet_list[i], alphabet_list[j]
                    decoder[a], decoder[b] = decoder[b], decoder[a]
                    new = _fitness(decoder, cipher_bigrams, cipher_letters)
                    if new > score:
                        score = new
                        improved = True
                    else:
                        decoder[a], decoder[b] = decoder[b], decoder[a]
        if score > best_score:
            best_key, best_score, best_decoder = _decoder_to_key(decoder), score, dict(decoder)

    decoded = "".join(best_decoder.get(ch.lower(), ch) for ch in text)
    return best_key, decoded, best_score


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("action", choices=("analyze", "solve-caesar", "solve-substitution"))
    parser.add_argument("--text", help="text to analyze ('-' reads stdin)")
    parser.add_argument("--file", type=Path, help="read text from a file")
    parser.add_argument("--restarts", type=int, default=10, help="hill-climb restarts (default 10)")
    parser.add_argument("--iters", type=int, default=1200, help="hill-climb iterations per restart")
    parser.add_argument("--seed", type=int, default=0, help="rng seed for reproducible solving")


def run(args: argparse.Namespace) -> int:
    message = resolve_text(args)
    fmt = "json" if args.json else "table"

    if args.action == "analyze":
        counts = letter_counts(message)
        n = sum(counts.values())
        if n == 0:
            fail("no a-z letters in the input — nothing to analyze")
        ic = index_of_coincidence(message)
        if ic >= 0.055:
            verdict = "monoalphabetic (Caesar or substitution) — try solve-caesar first"
        elif ic >= 0.045:
            verdict = "inconclusive — short text or a mixed scheme"
        else:
            verdict = "polyalphabetic (Vigenère?) or random — try kasiski/frequency per key position"
        shift = best_caesar_shift(message)
        summary = {
            "letters": n,
            "index_of_coincidence": round(ic, 4),
            "likely_caesar_shift": shift,
            "verdict": verdict,
        }
        rows = [
            {
                "letter": ch,
                "count": counts[ch],
                "freq_pct": round(counts[ch] / n * 100, 2),
                "english_pct": ENGLISH_FREQ[ch],
            }
            for ch in ALPHABET
        ]
        if args.json:
            print(json.dumps({**summary, "letters_detail": rows}, indent=2))
        else:
            print(render_record(summary, fmt))
            print()
            print(render_rows(rows))
        return 0

    if args.action == "solve-caesar":
        shift, decoded, chi = solve_caesar(message)
        if args.json:
            print(json.dumps({"shift": shift, "chi2": round(chi, 2), "output": decoded}, indent=2))
        else:
            note(f"best shift {shift} (chi2 {chi:.1f}) — decoded text:")
            print(decoded)
        return 0

    key, decoded, score = solve_substitution(message, args.restarts, args.iters, args.seed)
    if args.json:
        print(json.dumps({"key": key, "score": round(score, 2), "output": decoded}, indent=2))
    else:
        note(f"key (plain->cipher): {key}")
        note(f"fitness score: {score:.2f} — best-effort result, check it by eye")
        print(decoded)
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "freq",
        parents=[common_flags()],
        help="frequency analysis: English scoring, IC, Caesar/substitution auto-solve",
        description="English frequency analysis for classical ciphers.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="freq",
        description="English frequency analysis for classical ciphers.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
