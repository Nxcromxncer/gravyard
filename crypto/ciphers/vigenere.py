#!/usr/bin/env python3
"""Vigenère polyalphabetic cipher — encode/decode with a keyword.

The key advances only on letters; case and non-letters are preserved.
Classically broken via Kasiski examination + per-position frequency analysis.

Examples:
    gravyard crypto vigenere encode --key LEMON --text "ATTACK AT DAWN"
    gravyard crypto vigenere decode --key LEMON --text "LXFOPV EF RNHR"
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.input import resolve_text
from core.output import fail


def transform(text: str, key: str, sign: int) -> str:
    shifts = [ord(c) - 97 for c in key.lower() if "a" <= c <= "z"]
    if not shifts:
        fail("--key must contain at least one ASCII letter")
    out = []
    i = 0
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + sign * shifts[i % len(shifts)]) % 26 + 97))
            i += 1
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + sign * shifts[i % len(shifts)]) % 26 + 65))
            i += 1
        else:
            out.append(ch)
    return "".join(out)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("action", nargs="?", choices=("encode", "decode"), default="encode")
    parser.add_argument("--key", required=True, help="keyword (letters only)")
    parser.add_argument("--text", help="text to process ('-' reads stdin)")
    parser.add_argument("--file", type=Path, help="read text from a file")


def run(args: argparse.Namespace) -> int:
    message = resolve_text(args)
    result = transform(message, args.key, 1 if args.action == "encode" else -1)
    if args.json:
        print(json.dumps({"action": args.action, "key": args.key, "output": result}, indent=2))
    else:
        print(result)
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "vigenere",
        parents=[common_flags()],
        help="Vigenère cipher: encode/decode with a keyword",
        description="Vigenère polyalphabetic cipher — encode/decode with a keyword.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vigenere",
        description="Vigenère polyalphabetic cipher — encode/decode with a keyword.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
