#!/usr/bin/env python3
"""String extractor — printable strings (ASCII + UTF-16) with triage classes.

A stdlib `strings` replacement that also classifies what it finds (URLs,
file paths, registry keys, base64 blobs, interesting keywords) so triage
starts from signal, not from 4000 raw lines.

Static analysis only — the file is read, never executed.

Examples:
    gravyard reverse strings ./program
    gravyard reverse strings ./program --min 8 --class url --json
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success

ASCII_RE = re.compile(rb"[\x20-\x7e]{%d,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}")

URL_RE = re.compile(r"https?://[^\s\"'<>]{4,}", re.IGNORECASE)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
REGISTRY_RE = re.compile(
    r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU)\\[A-Za-z0-9_\\ .-]{3,}", re.IGNORECASE)
PATH_RE = re.compile(
    r"\b(?:[A-Za-z]:\\|/(?:usr|etc|var|opt|home|tmp|proc|windows)/)"
    r"[A-Za-z0-9_\\/. -]{2,}", re.IGNORECASE)
BASE64_RE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")

KEYWORDS = (
    "password", "passwd", "secret", "token", "apikey", "api_key",
    "debug", "kernel32", "ntdll", "virtualalloc", "shellcode",
    "cmd.exe", "powershell", "/bin/sh", "svchost", "registry",
    "software\\microsoft", "user-agent", "c2", "beacon", "persist",
)


def extract_strings(data: bytes, min_length: int = 5) -> list[str]:
    """ASCII + UTF-16LE printable runs — pure, unit-testable."""
    found = [m.group().decode("ascii") for m in
             re.finditer(rb"[\x20-\x7e]{%d,}" % min_length, data)]
    found += [m.group().decode("utf-16-le") for m in
              re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_length, data)]
    return found


def classify(value: str) -> str:
    lowered = value.lower()
    if URL_RE.search(value):
        return "url"
    if REGISTRY_RE.search(value):
        return "registry"
    if PATH_RE.search(value):
        return "path"
    if IP_RE.fullmatch(value):
        return "ip"
    if any(keyword in lowered for keyword in KEYWORDS):
        return "keyword"
    if len(value) >= 24 and BASE64_RE.fullmatch(value) and \
            _decodes_to_text(value):
        return "base64"
    return "generic"


def _decodes_to_text(value: str) -> bool:
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), validate=True)
    except Exception:
        return False
    return bool(decoded) and decoded.isascii() and \
        sum(32 <= b < 127 for b in decoded) / len(decoded) > 0.8


def analyze(data: bytes, min_length: int = 5) -> dict:
    strings = extract_strings(data, min_length)
    rows = [{"string": s[:300], "class": classify(s)} for s in strings]
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["class"]] = counts.get(row["class"], 0) + 1
    return {
        "total": len(rows),
        "classes": dict(sorted(counts.items(), key=lambda kv: -kv[1])),
        "strings": rows,
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="file to scan")
    parser.add_argument("--min", type=int, default=5, dest="min_length",
                        help="minimum string length (default 5)")
    parser.add_argument("--class", dest="klass",
                        choices=["url", "registry", "path", "ip", "keyword",
                                 "base64", "generic"],
                        help="show only one class")
    parser.add_argument("--limit", type=int, default=100)


def run(args: argparse.Namespace) -> int:
    try:
        data = Path(args.file).read_bytes()
    except OSError as exc:
        fail(str(exc))
    results = analyze(data, args.min_length)
    rows = results["strings"]
    if args.klass:
        rows = [r for r in rows if r["class"] == args.klass]
    if args.json:
        print(json.dumps({**results, "filtered": rows}, indent=2, default=str))
    else:
        print(render_record({"file": args.file, "total": results["total"],
                             "classes": results["classes"],
                             "shown": len(rows)}))
        if rows:
            print()
            print(render_rows(rows[:args.limit]))
            if len(rows) > args.limit:
                note(f"... {len(rows) - args.limit} more — use --json or --limit")
        else:
            note("no strings matched")
    success(f"{results['total']} string(s)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "strings",
        parents=[common_flags()],
        help="extract printable strings (ASCII+UTF-16) with triage classes",
        description="String & IOC extractor — printable strings with URL/path/"
                    "registry/base64/keyword classification.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="strings", parents=[common_flags()],
        description="String extractor (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
