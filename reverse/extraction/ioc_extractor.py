#!/usr/bin/env python3
"""IOC extractor — indicators of compromise from binary content.

Pulls network, host and identity indicators out of any file (binary,
script, document): URLs, domains, IPv4/IPv6 addresses, email addresses,
registry keys, file paths, mutex-like names and embedded hashes. Every
indicator keeps the string it came from for context.

Triage support for authorized analysis — extract, don't connect: nothing
here is ever contacted by the tool.

Examples:
    gravyard reverse ioc ./sample.bin
    gravyard reverse ioc ./sample.bin --json > iocs.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success, warn

from reverse.extraction.string_extractor import extract_strings

URL_RE = re.compile(r"\bhttps?://[^\s\"'<>\\)\]]{4,}", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+"
    r"(?:com|net|org|io|ru|cn|info|biz|xyz|top|online|site|club|me|cc|su|tk)\b",
    re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
                     r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
IPV6_RE = re.compile(r"\b(?:[0-9a-f]{1,4}:){4,7}[0-9a-f]{1,4}\b", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
REGISTRY_RE = re.compile(
    r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU)\\[A-Za-z0-9_\\ .-]{3,}")
MUTEX_RE = re.compile(r"\b(?:Global|Local)\\\\?[A-Za-z0-9_.{}\-]{4,}")
SHA_RE = re.compile(r"\b[0-9a-f]{64}\b|\b[0-9a-f]{40}\b|\b[0-9a-f]{32}\b",
                    re.IGNORECASE)
BTC_RE = re.compile(r"\b(?:bc1[a-z0-9]{20,}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")

# strings that pattern-match domains but are library constants
DOMAIN_NOISE = {"example.com", "example.org", "example.net", "w3.org",
                "schemas.microsoft.com", "purl.org", "xmlpull.org",
                "openssl.org", "gnu.org", "kernel.org", "python.org",
                "apache.org", "wikipedia.org", "adobe.com", "apache.org"}


def _dedupe(values: list[str]) -> list[str]:
    seen, out = set(), []
    for value in values:
        if value.lower() not in seen:
            seen.add(value.lower())
            out.append(value)
    return out


def extract_iocs(data: bytes) -> dict:
    strings = extract_strings(data, min_length=4)
    text = "\n".join(strings)
    urls = _dedupe(URL_RE.findall(text))
    domains = [d for d in _dedupe(DOMAIN_RE.findall(text))
               if d.lower() not in DOMAIN_NOISE and d.lower() not in
               {u.split("//")[-1].split("/")[0].lower() for u in urls}]
    ipv4 = _dedupe(IPV4_RE.findall(text))
    ipv6 = _dedupe(IPV6_RE.findall(text))
    emails = _dedupe(EMAIL_RE.findall(text))
    registry = _dedupe(REGISTRY_RE.findall(text))
    mutexes = _dedupe(MUTEX_RE.findall(text))
    hashes = _dedupe(SHA_RE.findall(text))
    btc = _dedupe(BTC_RE.findall(text))
    # private/reserved IP filter for noise reduction
    import ipaddress
    public_ipv4 = []
    for address in ipv4:
        try:
            addr = ipaddress.ip_address(address)
        except ValueError:
            continue
        if not (addr.is_private or addr.is_loopback or addr.is_reserved
                or addr.is_link_local or addr.is_multicast):
            public_ipv4.append(address)
    return {
        "urls": urls,
        "domains": domains,
        "ipv4": public_ipv4,
        "ipv4_private": [i for i in ipv4 if i not in public_ipv4],
        "ipv6": ipv6,
        "emails": emails,
        "registry": registry,
        "mutexes": mutexes,
        "embedded_hashes": hashes,
        "crypto_addresses": btc,
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="file to scan")
    parser.add_argument("--limit", type=int, default=40)


def run(args: argparse.Namespace) -> int:
    try:
        data = Path(args.file).read_bytes()
    except OSError as exc:
        fail(str(exc))
    results = extract_iocs(data)
    total = sum(len(v) for v in results.values())
    results = {"file": args.file, "total": total, **results}
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({"file": args.file, "total": total}))
        rows = []
        for kind in ("urls", "domains", "ipv4", "ipv6", "emails", "registry",
                     "mutexes", "embedded_hashes", "crypto_addresses"):
            for value in results[kind][:args.limit]:
                rows.append({"kind": kind, "indicator": value[:200]})
        if rows:
            print()
            print(render_rows(rows))
            if len(rows) >= args.limit * len([k for k in results if
                                              results.get(k)]):
                note("lists truncated — use --json for everything")
        else:
            note("no indicators found")
        if total:
            warn("indicators are triage data — never contact them outside a "
                 "sandboxed, authorized environment")
    success(f"{total} indicator(s)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "ioc",
        parents=[common_flags()],
        help="extract IOCs: URLs, domains, IPs, registry, mutexes, hashes",
        description="IOC extractor — network/host indicators with context; "
                    "extract-only (nothing is contacted).",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ioc", parents=[common_flags()],
        description="IOC extractor (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
