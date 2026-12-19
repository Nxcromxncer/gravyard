#!/usr/bin/env python3
"""Monoalphabetic substitution cipher — encode/decode with a 26-letter key.

The key is the cipher alphabet for a→z: key "QWERTYUIOPASDFGHJKLZXCVBNM"
maps a→q, b→w, c→e, ..., z→m. Use `genkey` to produce a random key, and
`gravyard crypto freq solve-substitution` to attack intercepted ciphertext.

Examples:
    gravyard crypto substitution genkey
    gravyard crypto substitution encode --key QWERTYUIOPASDFGHJKLZXCVBNM --text "hello"
    gravyard crypto substitution decode --key QWERTYUIOPASDFGHJKLZXCVBNM --text "itssg"
"""
from __future__ import annotations

import argparse
import json
import secrets
import string
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.input import resolve_text
from core.output import fail

ALPHABET = string.ascii_lowercase


def validate_key(key: str) -> str:
    k = key.strip().lower()
    if len(k) != 26 or not all("a" <= c <= "z" for c in k) or len(set(k)) != 26:
        fail("--key must be a 26-letter permutation of a-z (cipher alphabet for a..z)")
    return k


def transform(text: str, key: str, sign: int) -> str:
    key = key.strip().lower()
    if sign > 0:
        mapping = {ALPHABET[i]: key[i] for i in range(26)}
    else:
        mapping = {key[i]: ALPHABET[i] for i in range(26)}
    out = []
    for ch in text:
        low = ch.lower()
        if low in mapping:
            new = mapping[low]
            out.append(new.upper() if ch.isupper() else new)
        else:
            out.append(ch)
    return "".join(out)


def genkey() -> str:
    letters = list(ALPHABET)
    secrets.SystemRandom().shuffle(letters)
    return "".join(letters)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "action", nargs="?", choices=("encode", "decode", "genkey"), default="encode"
    )
    parser.add_argument("--key", help="26-letter cipher alphabet for a..z")
    parser.add_argument("--text", help="text to process ('-' reads stdin)")
    parser.add_argument("--file", type=Path, help="read text from a file")


def run(args: argparse.Namespace) -> int:
    if args.action == "genkey":
        key = genkey()
        if args.json:
            print(json.dumps({"key": key}, indent=2))
        else:
            print(key)
        return 0

    if not args.key:
        fail("encode/decode need --key (26-letter cipher alphabet); try the genkey action")
    key = validate_key(args.key)
    message = resolve_text(args)
    result = transform(message, key, 1 if args.action == "encode" else -1)
    if args.json:
        print(json.dumps({"action": args.action, "output": result}, indent=2))
    else:
        print(result)
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "substitution",
        parents=[common_flags()],
        help="substitution cipher: encode/decode/genkey",
        description="Monoalphabetic substitution cipher — encode/decode with a 26-letter key.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="substitution",
        description="Monoalphabetic substitution cipher — encode/decode with a 26-letter key.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
