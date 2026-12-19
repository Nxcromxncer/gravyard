#!/usr/bin/env python3
"""security.txt checker (RFC 9116): how does this site want vulnerability reports?

Fetches /.well-known/security.txt (and the legacy /security.txt), parses the
fields, and checks the RFC requirements: a Contact field must exist, Expires
should be present and under 12 months away, and machine-readable links
(CSAF, Policy, Encryption) are surfaced.

Passive: two GETs against in-scope targets.

Examples:
    gravyard webtest security-txt --url https://example.com
    gravyard webtest security-txt --url http://localhost:8000 --json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, success, warn
from webtest import http_client

WELL_KNOWN = "/.well-known/security.txt"
LEGACY = "/security.txt"
RFC_FIELDS = ("contact", "expires", "encryption", "acknowledgments", "policy",
              "preferred-languages", "csaf", "hiring")


def parse_security_txt(text: str) -> dict[str, list[str]]:
    """Parse RFC 9116 field/value lines — pure, unit-testable."""
    fields: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        field_name, sep, value = line.partition(":")
        if not sep:
            continue  # not a valid field line — ignored like parsers do
        fields.setdefault(field_name.strip().lower(), []).append(value.strip())
    return fields


def _parse_expires(value: str) -> datetime | None:
    value = value.strip()
    formats = ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ",
               "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z")
    for fmt in formats:
        try:
            parsed = datetime.strptime(value, fmt)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def analyze(fields: dict[str, list[str]], now: datetime | None = None) -> list[str]:
    """RFC 9116 sanity checks — returns human-readable flags."""
    now = now or datetime.now(timezone.utc)
    flags = []
    if not fields.get("contact"):
        flags.append("no Contact field — reports have nowhere to go (RFC requirement)")
    expires_values = fields.get("expires")
    if not expires_values:
        flags.append("no Expires field — required by RFC 9116 to be present")
    else:
        parsed = _parse_expires(expires_values[0])
        if parsed is None:
            flags.append(f"Expires is not a valid timestamp: {expires_values[0]!r}")
        else:
            days = (parsed - now).total_seconds() / 86400
            if days < 0:
                flags.append(f"Expires is in the past ({parsed.date()}) — file is stale")
            elif days > 366:
                flags.append(f"Expires more than a year out ({parsed.date()}) — "
                             "RFC recommends under 12 months")
    if fields.get("contact"):
        mailtos = [c for c in fields["contact"] if c.lower().startswith("mailto:")]
        https = [c for c in fields["contact"] if c.lower().startswith("https://")]
        if not mailtos and not https:
            flags.append("Contact entries use an unusual scheme — prefer mailto: or https://")
    return flags


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True, help="site base URL (e.g. https://example.com)")


def run(args: argparse.Namespace) -> int:
    base = args.url.rstrip("/")
    found_path, response = None, None
    for path in (WELL_KNOWN, LEGACY):
        try:
            candidate = http_client.request(base + path, timeout=10, follow=True)
        except ConnectionError as exc:
            fail(str(exc))
        if candidate.status == 200 and "text/" in candidate.header("content-type", "text/plain"):
            found_path, response = path, candidate
            break
    if response is None:
        warn(f"no security.txt at {WELL_KNOWN} or {LEGACY} — security reports have no "
             "documented channel (RFC 9116)")
        print(render_record({"found": False}, fmt="json" if args.json else "table"))
        return 0

    fields = parse_security_txt(response.text)
    flags = analyze(fields)
    record = {
        "found": True,
        "path": found_path,
        "fields": fields,
        "flags": flags,
        "unknown_fields": sorted(set(fields) - set(RFC_FIELDS)),
    }
    if args.json:
        print(json.dumps(record, indent=2))
    else:
        print(render_record(record))
        for flag in flags:
            warn(flag)
        if not flags:
            success("security.txt is present and RFC 9116 sane")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "security-txt",
        parents=[common_flags()],
        help="check /.well-known/security.txt (RFC 9116) and validate its fields",
        description="security.txt checker — disclosure channels, required fields, expiry sanity.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="security-txt",
        description="security.txt checker — disclosure channels, required fields, expiry sanity.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
