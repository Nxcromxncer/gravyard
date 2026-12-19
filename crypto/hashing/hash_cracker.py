#!/usr/bin/env python3
"""Dictionary and brute-force hash cracker for CTF labs and your own hashes.

AUTHORIZED USE ONLY — crack hashes you created, CTF challenges, or hashes you
have the owner's written permission to test. Unauthorized password cracking
is illegal in most jurisdictions (India: IT Act, 2000 §43/§66). This tool is
deliberately single-threaded pure Python: it is for learning, not for speed.

Supported algorithms: md5, sha1, sha256, sha512, ntlm.
NTLM cannot be auto-detected (its 32-char hex looks exactly like MD5) —
pass --algo ntlm explicitly.

Examples:
    gravyard crypto hash-crack 5d41402abc4b2a76b9719d911017c592 \
        --wordlist /usr/share/wordlists/rockyou.txt
    gravyard crypto hash-crack <hash> --brute --charset abc123 --max-len 4
    gravyard crypto hash-crack <hash> --algo ntlm --wordlist words.txt
    gravyard crypto hash-crack <hash> --wordlist w.txt --salt "xyz" --salt-position suffix
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import struct
import string
import sys
import time
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.config import get_setting
from core.logging import get_logger
from core.output import fail, render_rows, success, warn

log = get_logger("gravyard.crypto.hash-crack")

SUPPORTED = ("md5", "sha1", "sha256", "sha512", "ntlm")
LENGTH_TO_ALGO = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
PROGRESS_EVERY = 200_000


def _md4(data: bytes) -> bytes:
    """Pure-python MD4 (RFC 1320) — OpenSSL 3 dropped MD4, NTLM still needs it."""
    M32 = 0xFFFFFFFF

    def rot(x: int, n: int) -> int:
        return ((x << n) | (x >> (32 - n))) & M32

    msg = bytearray(data)
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", len(data) * 8)

    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    for off in range(0, len(msg), 64):
        x = struct.unpack_from("<16I", msg, off)
        a, b, c, d = h
        for i, s in zip(range(16), (3, 7, 11, 19) * 4):
            a = rot((a + ((b & c) | (~b & d)) + x[i]) & M32, s)
            a, b, c, d = d, a, b, c
        for i, s in zip((0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15), (3, 5, 9, 13) * 4):
            a = rot((a + ((b & c) | (b & d) | (c & d)) + x[i] + 0x5A827999) & M32, s)
            a, b, c, d = d, a, b, c
        for i, s in zip((0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15), (3, 9, 11, 15) * 4):
            a = rot((a + (b ^ c ^ d) + x[i] + 0x6ED9EBA1) & M32, s)
            a, b, c, d = d, a, b, c
        h = [(v + w) & M32 for v, w in zip(h, (a, b, c, d))]
    return struct.pack("<4I", *h)


def _algo_for(digest: str, explicit: str) -> str:
    if explicit != "auto":
        return explicit
    algo = LENGTH_TO_ALGO.get(len(digest))
    if not algo:
        fail(
            f"cannot auto-detect the algorithm for a {len(digest)}-char digest; "
            f"use --algo ({', '.join(SUPPORTED)})"
        )
    return algo


def _digest(algo: str, candidate: str, salt: str | None, position: str) -> str:
    text = candidate
    if salt:
        text = f"{salt}{candidate}" if position == "prefix" else f"{candidate}{salt}"
    if algo == "ntlm":
        return _md4(text.encode("utf-16le")).hex()
    return hashlib.new(algo, text.encode("utf-8")).hexdigest()


def _attempt(word: str, targets: dict, algos: set, args) -> str | None:
    """Hash one candidate against every target algorithm; return hit or None."""
    for algo in algos:
        digest = _digest(algo, word, args.salt, args.salt_position)
        if digest in targets:
            return digest
    return None


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("hashes", nargs="*", metavar="HASH", help="hash(es) to crack")
    parser.add_argument("--hashes-file", type=Path, help="file with one hash per line")
    parser.add_argument("--wordlist", type=Path, help="dictionary file, one candidate per line")
    parser.add_argument(
        "--algo", default="auto", choices=("auto", *SUPPORTED),
        help="hash algorithm (default: auto-detect from digest length)",
    )
    parser.add_argument("--salt", help="salt prepended/appended to each candidate")
    parser.add_argument(
        "--salt-position", choices=("prefix", "suffix"), default="prefix", help="default: prefix"
    )
    parser.add_argument("--brute", action="store_true", help="brute-force mode instead of a wordlist")
    parser.add_argument(
        "--charset", default=string.ascii_lowercase + string.digits,
        help="characters for brute mode (default: a-z0-9)",
    )
    parser.add_argument("--min-len", type=int, default=1, help="brute mode minimum length (default 1)")
    parser.add_argument("--max-len", type=int, default=4, help="brute mode maximum length (default 4)")
    parser.add_argument(
        "--max-candidates", type=int, default=10_000_000,
        help="safety cap on brute-mode keyspace (default 10M)",
    )


def run(args: argparse.Namespace) -> int:
    raw_order: list[str] = [h.strip() for h in args.hashes if h.strip()]
    if args.hashes_file:
        raw_order += [
            line.strip() for line in args.hashes_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    if not raw_order:
        fail("provide hashes (positional) or --hashes-file")
    if args.wordlist is None and not args.brute:
        configured = get_setting("crypto", "default_wordlist")
        if configured:
            args.wordlist = Path(configured)
    if args.wordlist is None and not args.brute:
        fail("choose a mode: --wordlist FILE or --brute")
    if args.wordlist is not None and not args.wordlist.is_file():
        fail(f"no such wordlist: {args.wordlist}")
    if args.min_len > args.max_len:
        fail("--min-len must be <= --max-len")

    targets = {d.lower(): _algo_for(d.lower(), args.algo) for d in raw_order}
    algos = set(targets.values())
    found: dict[str, str] = {}
    tried = 0
    started = time.monotonic()

    if args.brute:
        keyspace = sum(len(args.charset) ** n for n in range(args.min_len, args.max_len + 1))
        if keyspace > args.max_candidates:
            fail(
                f"brute keyspace is {keyspace:,} candidates (cap {args.max_candidates:,}); "
                "narrow --charset/--max-len or raise --max-candidates"
            )
        warn(f"brute-forcing {keyspace:,} candidates — pure Python, this is slow (lab use)")
        for n in range(args.min_len, args.max_len + 1):
            for tup in itertools.product(args.charset, repeat=n):
                if len(found) == len(targets):
                    break
                word = "".join(tup)
                hit = _attempt(word, targets, algos, args)
                tried += 1
                if hit:
                    found[hit] = word
                    success(f"{hit} = {word!r} ({targets[hit]})")
                if tried % PROGRESS_EVERY == 0:
                    _log_progress(tried, found, started)
    else:
        with args.wordlist.open("rb") as fh:
            for raw_line in fh:
                if len(found) == len(targets):
                    break
                word = raw_line.rstrip(b"\r\n").decode("latin-1")
                hit = _attempt(word, targets, algos, args)
                tried += 1
                if hit:
                    found[hit] = word
                    success(f"{hit} = {word!r} ({targets[hit]})")
                if tried % PROGRESS_EVERY == 0:
                    _log_progress(tried, found, started)

    rows = [
        {
            "hash": d,
            "algorithm": targets[d],
            "status": "cracked" if d in found else "not found",
            "plaintext": found.get(d),
        }
        for d in dict.fromkeys(raw_order)  # keep order, drop dupes
    ]
    print(render_rows(rows))
    elapsed = time.monotonic() - started
    log.info("%s candidates in %.1fs (%s/s)", f"{tried:,}", elapsed, f"{tried / max(elapsed, 1e-9):,.0f}")
    return 0 if len(found) == len(targets) else 1


def _log_progress(tried: int, found: dict, started: float) -> None:
    rate = tried / max(time.monotonic() - started, 1e-9)
    log.info("%s candidates tried, %s cracked, %s/s", f"{tried:,}", len(found), f"{rate:,.0f}")


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "hash-crack",
        parents=[common_flags()],
        help="dictionary/brute-force crack weak hashes (CTF labs, your own hashes)",
        description="Dictionary and brute-force hash cracker for CTF labs and your own hashes.",
        epilog="AUTHORIZED USE ONLY: CTF challenges, your own test hashes, or written permission. "
        "NTLM needs --algo ntlm (32-char NTLM hex is indistinguishable from MD5).",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hash-crack",
        description="Dictionary and brute-force hash cracker for CTF labs and your own hashes.",
        epilog="AUTHORIZED USE ONLY: CTF challenges, your own test hashes, or written permission.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
