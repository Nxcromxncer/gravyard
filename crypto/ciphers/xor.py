#!/usr/bin/env python3
"""XOR cipher — repeating-key encode/decode and single-byte brute-force.

XOR is symmetric: encode and decode are the same operation. Repeating-key
XOR is trivially breakable; the `brute` action cracks single-byte keys by
scoring candidates against English letter frequencies (Cryptopals classic).

Examples:
    gravyard crypto xor encode --text "Hello" --key supersecret
    gravyard crypto xor encode --text "Hi" --key-hex 4b4559 --format base64
    gravyard crypto xor decode --text 3ba80f2b --key-hex 4b4559
    gravyard crypto xor brute --text 1b37373331363f78151b7f2b783431333d...
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.input import resolve_text
from core.output import fail, render_rows, success
from crypto.ciphers.frequency import english_char_score


def xor_bytes(data: bytes, key: bytes) -> bytes:
    if not key:
        fail("key must not be empty")
    klen = len(key)
    return bytes(b ^ key[i % klen] for i, b in enumerate(data))


def _key_bytes(args) -> bytes:
    if args.key_hex:
        try:
            key = bytes.fromhex(args.key_hex)
        except ValueError:
            fail(f"--key-hex is not valid hex: {args.key_hex!r}")
        if not key:
            fail("--key-hex must not be empty")
        return key
    if args.key:
        return args.key.encode("utf-8")
    fail("provide a key: --key TEXT or --key-hex HEX")


def _cipher_bytes(args) -> bytes:
    """Parse the ciphertext from --text/--file/stdin as hex, else base64."""
    text = resolve_text(args)
    cleaned = "".join(text.split())
    try:
        return bytes.fromhex(cleaned)
    except ValueError:
        try:
            return base64.b64decode(cleaned, validate=True)
        except Exception:
            fail("ciphertext is neither valid hex nor base64")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "action", nargs="?", choices=("encode", "decode", "brute"), default="encode"
    )
    parser.add_argument("--key", help="key as text (repeating-key XOR)")
    parser.add_argument("--key-hex", help="key as hex bytes")
    parser.add_argument("--text", help="message / ciphertext ('-' reads stdin)")
    parser.add_argument("--file", type=Path, help="read message/ciphertext from a file")
    parser.add_argument(
        "--format", choices=("hex", "base64"), default="hex", help="encode output format"
    )
    parser.add_argument("--top", type=int, default=5, help="brute mode: show N best candidates")


def run(args: argparse.Namespace) -> int:
    if args.action == "encode":
        key = _key_bytes(args)
        message = resolve_text(args)
        encrypted = xor_bytes(message.encode("utf-8"), key)
        output = encrypted.hex() if args.format == "hex" else base64.b64encode(encrypted).decode()
        if args.json:
            print(json.dumps({"action": "encode", "format": args.format, "output": output}, indent=2))
        else:
            print(output)
        return 0

    if args.action == "decode":
        key = _key_bytes(args)
        ciphertext = _cipher_bytes(args)
        plain = xor_bytes(ciphertext, key).decode("utf-8", errors="replace")
        if args.json:
            print(json.dumps({"action": "decode", "output": plain}, indent=2))
        else:
            print(plain)
        return 0

    ciphertext = _cipher_bytes(args)
    rows = []
    for k in range(256):
        candidate = xor_bytes(ciphertext, bytes([k])).decode("latin-1")
        printable = sum(c.isprintable() or c in "\r\n\t" for c in candidate) / max(len(candidate), 1)
        rows.append(
            {
                "key_hex": f"0x{k:02x}",
                "key_char": repr(chr(k)),
                "score": round(english_char_score(candidate), 2),
                "printable_pct": round(printable * 100, 1),
                "preview": candidate[:64],
            }
        )
    rows.sort(key=lambda r: (r["score"], r["printable_pct"]), reverse=True)
    rows = rows[: max(1, args.top)]
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print(render_rows(rows, columns=["key_hex", "key_char", "score", "printable_pct", "preview"]))
        success(f"most likely key: {rows[0]['key_hex']} ({rows[0]['key_char']})")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "xor",
        parents=[common_flags()],
        help="XOR cipher: encode/decode + single-byte brute-force",
        description="XOR cipher — repeating-key encode/decode and single-byte brute-force.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="xor",
        description="XOR cipher — repeating-key encode/decode and single-byte brute-force.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
