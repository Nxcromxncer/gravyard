#!/usr/bin/env python3
"""Generate cryptographically secure random keys (CSPRNG, secrets module).

Keys are meant for `gravyard crypto fileenc --key-file` or any other use of
raw symmetric key material. Store key files like passwords: private, backed
up, never committed.

Examples:
    gravyard crypto keygen --bits 256
    gravyard crypto keygen --bits 256 --out key.bin        # raw bytes, chmod 600
    gravyard crypto keygen --count 5 --format base64
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, render_rows, success


def _format(key: bytes, fmt: str) -> str:
    if fmt == "hex":
        return key.hex()
    return base64.b64encode(key).decode()


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--bits", type=int, default=256, help="key size in bits, multiple of 8 (default 256)")
    parser.add_argument("--count", type=int, default=1, help="number of keys (default 1)")
    parser.add_argument("--format", choices=("hex", "base64", "raw"), default="hex")
    parser.add_argument("--out", type=Path, help="write a single key as raw bytes to a file (chmod 600)")
    parser.add_argument("--force", action="store_true", help="overwrite --out if it exists")


def run(args: argparse.Namespace) -> int:
    if args.bits <= 0 or args.bits % 8:
        fail("--bits must be a positive multiple of 8")
    if args.count < 1:
        fail("--count must be >= 1")
    if args.out:
        if args.count != 1:
            fail("--out writes a single key: drop --count or drop --out")
        if args.out.exists() and not args.force:
            fail(f"refusing to overwrite {args.out} (use --force)")
        key = secrets.token_bytes(args.bits // 8)
        args.out.write_bytes(key)
        os.chmod(args.out, 0o600)
        success(f"wrote {args.bits}-bit key to {args.out} (mode 600)")
        print(render_record(
            {"file": str(args.out), "bits": args.bits, "format": "raw",
             "sha256_fingerprint": hashlib.sha256(key).hexdigest()[:32]},
            fmt="json" if args.json else "table",
        ))
        return 0
    if args.format == "raw":
        fail("raw output only makes sense with --out")

    rows = [{"bits": args.bits, "format": args.format, "key": _format(secrets.token_bytes(args.bits // 8), args.format)}
            for _ in range(args.count)]
    if args.json:
        print(json.dumps(rows, indent=2))
    elif len(rows) == 1:
        print(render_record(rows[0]))
    else:
        print(render_rows(rows))
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "keygen",
        parents=[common_flags()],
        help="generate random symmetric keys (secrets CSPRNG)",
        description="Generate cryptographically secure random keys for file encryption or other symmetric use.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="keygen",
        description="Generate cryptographically secure random keys.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
