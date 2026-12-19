#!/usr/bin/env python3
"""Generate cryptographic hashes of text or files.

Supported: MD5 and SHA-1 (legacy — checksums and CTF labs only), SHA-2,
SHA-3 and BLAKE2. For password *storage* use a slow KDF (argon2/bcrypt),
never a plain hash.

Examples:
    gravyard crypto hash-gen --text "hello" --algo sha256
    gravyard crypto hash-gen --file backup.tar --algo sha256 --check e3b0c4...
    gravyard crypto hash-gen --text "hello" --all --json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

if not __package__:  # running as a plain script — make the repo importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, failure, render_record, render_rows, success

ALGORITHMS = {
    "md5": "legacy, collision-broken — checksums/CTF only",
    "sha1": "legacy, collision-broken — verification only",
    "sha256": "recommended default",
    "sha384": "SHA-2 family",
    "sha512": "SHA-2 family",
    "sha3-256": "SHA-3 (Keccak) standard",
    "sha3-512": "SHA-3 (Keccak) standard",
    "blake2s": "fast, 256-bit",
    "blake2b": "fast, up to 512-bit",
}

CHUNK = 1 << 20


def _new(name: str):
    try:
        return hashlib.new(name.replace("-", "_"))
    except ValueError:
        supported = ", ".join(sorted(ALGORITHMS))
        fail(f"unsupported algorithm {name!r} (supported: {supported})")


def resolve_source(args) -> tuple[str, object, str]:
    """Message source as ('bytes', data, label) or ('file', path, label)."""
    text = getattr(args, "text", None)
    file = getattr(args, "file", None)
    if text is not None and file is not None:
        fail("choose either --text or --file, not both")
    if text is not None:
        if text == "-":
            return "bytes", sys.stdin.buffer.read(), "stdin"
        return "bytes", text.encode("utf-8"), "text"
    if file is not None:
        path = Path(file)
        if not path.is_file():
            fail(f"no such file: {path}")
        return "file", path, str(path)
    if not sys.stdin.isatty():
        return "bytes", sys.stdin.buffer.read(), "stdin"
    fail("no input given: use --text, --file, or pipe data on stdin")


def digest_source(name: str, kind: str, value) -> str:
    h = _new(name)
    if kind == "bytes":
        h.update(value)
    else:
        with Path(value).open("rb") as fh:
            for block in iter(lambda: fh.read(CHUNK), b""):
                h.update(block)
    return h.hexdigest()


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--text", help="message to hash ('-' reads stdin)")
    parser.add_argument("--file", type=Path, help="file to hash (streamed in chunks)")
    parser.add_argument(
        "--algo", dest="algos", action="append", metavar="ALGO",
        choices=sorted(ALGORITHMS),
        help=f"algorithm, repeatable (default: sha256; one of: {', '.join(sorted(ALGORITHMS))})",
    )
    parser.add_argument("--all", action="store_true", help="compute every supported algorithm")
    parser.add_argument("--check", metavar="HEX", help="verify against an expected digest")


def run(args: argparse.Namespace) -> int:
    kind, value, label = resolve_source(args)
    names = sorted(ALGORITHMS) if args.all else (args.algos or ["sha256"])
    rows = [
        {
            "algorithm": name,
            "digest": digest_source(name, kind, value),
            "bits": None,
            "note": ALGORITHMS[name],
        }
        for name in names
    ]
    for row in rows:
        row["bits"] = len(row["digest"]) * 4

    verified: bool | None = None
    if args.check:
        expected = args.check.strip().lower()
        verified = any(r["digest"] == expected for r in rows)

    if args.json:
        payload: dict = {"input": label, "hashes": rows}
        if verified is not None:
            payload["verified"] = verified
        print(json.dumps(payload, indent=2))
    else:
        if verified is True:
            success("digest matches expected value")
        elif verified is False:
            failure("digest does NOT match expected value")
        body = render_record(rows[0]) if len(rows) == 1 else render_rows(rows)
        print(body)
    return 1 if verified is False else 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "hash-gen",
        parents=[common_flags()],
        help="generate hashes (SHA-2/SHA-3/BLAKE2, legacy MD5/SHA-1)",
        description="Generate cryptographic hashes of text or files.",
        epilog="For password storage use a slow KDF (argon2/bcrypt), never a plain hash.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hash-gen",
        description="Generate cryptographic hashes of text or files.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
