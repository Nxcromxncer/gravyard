#!/usr/bin/env python3
"""Generate and verify HMAC message authentication codes (RFC 2104).

HMAC proves integrity and authenticity with a shared secret key. Verification
uses hmac.compare_digest — constant-time, as it should be done.

Examples:
    gravyard crypto hmac generate --text "transfer 100" --key s3cret
    gravyard crypto hmac verify --text "transfer 100" --key s3cret --mac <hex>
    python crypto/hashing/hmac_tool.py --file backup.tar --ask-key
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, failure, render_record, success
from crypto.hashing.hash_generator import resolve_source


def _load_key(args) -> bytes:
    if args.key is not None:
        return args.key.encode("utf-8")
    if args.key_file is not None:
        return Path(args.key_file).read_bytes().rstrip(b"\r\n")
    return getpass.getpass("HMAC key: ").encode("utf-8")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "action", nargs="?", choices=("generate", "verify"), default="generate",
        help="default: generate",
    )
    parser.add_argument("--key", help="HMAC key (prefer --key-file or a prompt for real use)")
    parser.add_argument("--key-file", type=Path, help="read the key from a file")
    parser.add_argument("--ask-key", action="store_true", help="prompt for the key without echo")
    parser.add_argument("--text", help="message to authenticate ('-' reads stdin)")
    parser.add_argument("--file", type=Path, help="file to authenticate")
    parser.add_argument(
        "--algo", default="sha256",
        help="hashlib algorithm: sha256, sha3-256, blake2b, ... (default: sha256)",
    )
    parser.add_argument("--mac", metavar="HEX", help="expected MAC for the verify action")


def run(args: argparse.Namespace) -> int:
    key = _load_key(args)
    algo = args.algo.lower()
    try:
        hashlib.new(algo.replace("-", "_"))
    except ValueError:
        fail(f"unsupported --algo {args.algo!r} (try sha256, sha3-256, blake2b, ...)")
    kind, value, label = resolve_source(args)
    data = value if kind == "bytes" else Path(value).read_bytes()

    mac = hmac.new(key, data, algo.replace("-", "_")).hexdigest()
    if args.action == "generate":
        print(render_record(
            {"action": "generate", "algorithm": algo, "input": label, "mac": mac},
            fmt="json" if args.json else "table",
        ))
        return 0

    if not args.mac:
        fail("verify needs --mac HEX")
    matches = hmac.compare_digest(mac, args.mac.strip().lower())
    record = {"action": "verify", "algorithm": algo, "input": label, "mac": mac, "matches": matches}
    if args.json:
        print(json.dumps(record, indent=2))
    else:
        print(render_record(record))
        if matches:
            success("MAC matches — message is authentic")
        else:
            failure("MAC mismatch — message was modified or the key differs")
    return 0 if matches else 1


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "hmac",
        parents=[common_flags()],
        help="generate/verify HMAC codes (RFC 2104)",
        description="Generate and verify HMAC message authentication codes (RFC 2104).",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hmac",
        description="Generate and verify HMAC message authentication codes (RFC 2104).",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
