#!/usr/bin/env python3
"""Binary similarity — n-gram and ssdeep-style fuzzy comparison.

Two independent measures:
- n-gram Jaccard over byte n-grams (exact-set; good for near-identical)
- a stdlib ssdeep-like rolling-hash block signature with edit-distance
  similarity (tolerates insertions/deletions, like ssdeep)

Examples:
    gravyard reverse similarity old.bin new.bin
    gravyard reverse similarity old.bin new.bin --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, success

BLOCK_SIZE = 3
ROLL_WINDOW = 7
AVERAGE_BLOCK = 64
MIN_BLOCK = 3
MAX_BLOCK = 3 * AVERAGE_BLOCK


def ngram_similarity(a: bytes, b: bytes, n: int = 4) -> float:
    """Jaccard over byte n-grams — pure, unit-testable."""
    if not a or not b:
        return 0.0
    grams_a = {a[i:i + n] for i in range(len(a) - n + 1)}
    grams_b = {b[i:i + n] for i in range(len(b) - n + 1)}
    union = grams_a | grams_b
    return round(len(grams_a & grams_b) / len(union), 4) if union else 1.0


# -- ssdeep-style -----------------------------------------------------------

def _bigger_than_int(value: int) -> int:
    return (value * 2) % 0xFFFFFFFF


def _roll_hash(data: bytes) -> int:
    h = 0
    for byte in data:
        h = ((h << 1) + byte + 1) & 0xFFFFFFFF
    return h


def block_signature(data: bytes, block: int) -> list[bytes]:
    """Context-triggered piecewise hashing (ssdeep algorithm, simplified)."""
    if not data:
        return []
    signature: list[bytes] = []
    window = b""
    run = 0
    for byte in data:
        window = (window + bytes([byte]))[-ROLL_WINDOW:]
        run = _bigger_than_int(run) + byte
        if run % block == (block - 1) and len(window) == ROLL_WINDOW:
            signature.append(window)
            window = b""
    signature.append(window)  # trailing partial block
    return signature


def _edit_distance_blocks(a: list[bytes], b: list[bytes]) -> int:
    """Levenshtein distance over block sequences (bounded work)."""
    if len(a) > 4096 or len(b) > 4096:
        return abs(len(a) - len(b))
    previous = list(range(len(b) + 1))
    for i, block_a in enumerate(a, 1):
        current = [i]
        for j, block_b in enumerate(b, 1):
            current.append(min(
                previous[j] + 1,             # deletion
                current[j - 1] + 1,          # insertion
                previous[j - 1] + (block_a != block_b),  # substitution
            ))
        previous = current
    return previous[-1]


def fuzzy_similarity(a: bytes, b: bytes) -> float:
    """ssdeep-like similarity in [0,1]; 0 for wildly different inputs."""
    if not a or not b:
        return 0.0
    block = _pick_block(min(len(a), len(b)))
    sig_a = block_signature(a, block)
    sig_b = block_signature(b, block)
    if not sig_a or not sig_b:
        return 1.0 if a == b else 0.0
    distance = _edit_distance_blocks(sig_a, sig_b)
    score = 1.0 - distance / max(len(sig_a), len(sig_b))
    return round(max(0.0, score), 4)


def _pick_block(size: int) -> int:
    block = AVERAGE_BLOCK // 2
    while block * MIN_BLOCK < size and block < MAX_BLOCK:
        block *= 2
    return max(BLOCK_SIZE, block)


def compare(a: bytes, b: bytes) -> dict:
    return {
        "ngram": ngram_similarity(a, b, 4),
        "fuzzy": fuzzy_similarity(a, b),
        "size_a": len(a),
        "size_b": len(b),
        "size_delta": len(b) - len(a),
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("old", help="first file")
    parser.add_argument("new", help="second file")


def run(args: argparse.Namespace) -> int:
    try:
        a = Path(args.old).read_bytes()
        b = Path(args.new).read_bytes()
    except OSError as exc:
        fail(str(exc))
    results = {"old": args.old, "new": args.new, **compare(a, b)}
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record(results))
        verdict = max(results["ngram"], results["fuzzy"])
        if verdict >= 0.9:
            note("very similar — likely the same build with small changes")
        elif verdict >= 0.5:
            note("moderately similar — shared codebase, meaningful changes")
        else:
            note("low similarity — different builds or heavy modification")
    success(f"ngram {results['ngram']} / fuzzy {results['fuzzy']}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "similarity",
        parents=[common_flags()],
        help="n-gram + ssdeep-style fuzzy similarity of two files",
        description="Binary similarity analyzer — Jaccard n-grams and a "
                    "rolling-hash block signature with edit distance.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="similarity", parents=[common_flags()],
        description="Binary similarity analyzer (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
