#!/usr/bin/env python3
"""Content-Type analyzer: MIME mismatches and content-sniffing exposure.

Fetches one URL and compares the declared Content-Type against what the
bytes actually look like (magic-byte sniffing). A mismatch matters when
X-Content-Type-Options: nosniff is absent: browsers may reinterpret the
body — a "text/html" upload endpoint serving images, or a JSON endpoint
that echoes user HTML, both become script-execution primitives.

AUTHORIZED USE: one GET against targets in scope.

Examples:
    gravyard webtest content-type --url https://in-scope.example/uploads/cv.pdf
    gravyard webtest content-type --url http://localhost:8080/api/data --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, success, warn
from webtest import http_client

MAGIC_SIGNATURES = (
    (b"%PDF", "application/pdf"),
    (b"PK\x03\x04", "application/zip"),
    (b"\x89PNG", "image/png"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"\x1f\x8b", "application/gzip"),
    (b"MZ", "application/x-msdownload"),
    (b"#!/", "text/x-shellscript"),
    (b"<?php", "text/x-php"),
)


def sniff(data: bytes) -> str:
    """Guess the MIME type of a body from magic bytes / structure."""
    stripped = data.lstrip(b" \t\r\n")
    for magic, mime in MAGIC_SIGNATURES:
        if stripped.startswith(magic):
            return mime
    head = stripped[:512].lower()
    if head.startswith(b"<!doctype html") or head.startswith(b"<html"):
        return "text/html"
    if head.startswith(b"{") or head.startswith(b"["):
        return "application/json"
    if head.startswith(b"<"):
        return "text/xml"
    if data and all(32 <= b <= 126 or b in (9, 10, 13) for b in data[:1024]):
        return "text/plain"
    return "application/octet-stream"


def _related(declared: str, sniffed: str) -> bool:
    """True when the two types are close enough not to matter."""
    families = {
        "text/html": {"text/html", "text/plain", "application/xhtml+xml"},
        "application/json": {"application/json", "text/plain", "text/javascript"},
        "image/": {"image/png", "image/jpeg", "image/gif", "image/webp"},
        "application/pdf": {"application/pdf"},
        "application/zip": {"application/zip", "application/x-zip-compressed"},
    }
    for family, members in families.items():
        if sniffed in members and (declared == family or declared in members
                                   or declared.startswith(family)):
            return True
    return declared == sniffed


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True)
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification")


def run(args: argparse.Namespace) -> int:
    try:
        response = http_client.request(args.url, insecure=args.insecure, follow=True)
    except ConnectionError as exc:
        fail(str(exc))
    declared = response.header("content-type").split(";")[0].strip().lower()
    guessed = sniff(response.body)
    nosniff = response.header("x-content-type-options").lower() == "nosniff"
    mismatch = bool(declared) and not _related(declared, guessed)

    issues: list[str] = []
    if mismatch:
        issues.append(f"declared {declared!r} but body looks like {guessed!r}")
    if mismatch and not nosniff:
        issues.append("no X-Content-Type-Options: nosniff — browsers may sniff and reinterpret")
    if not declared:
        issues.append("no Content-Type header at all — browsers will sniff")

    record = {
        "url": response.url,
        "status": response.status,
        "declared": declared or "-",
        "sniffed": guessed,
        "bytes": len(response.body),
        "nosniff": nosniff,
        "issues": issues,
    }
    if args.json:
        print(json.dumps(record, indent=2))
    else:
        print(render_record(record))
    if mismatch and not nosniff:
        warn("MIME mismatch without nosniff — content-type confusion is exploitable here")
        return 1
    if issues:
        warn("; ".join(issues))
        return 0
    success("declared type matches the body, nosniff present" if nosniff
            else "declared type matches the body")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "content-type",
        parents=[common_flags()],
        help="compare declared Content-Type with actual bytes (sniffing exposure)",
        description="Content-Type/MIME analyzer — mismatches and missing nosniff.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="content-type",
        description="Content-Type/MIME analyzer — mismatches and missing nosniff.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
