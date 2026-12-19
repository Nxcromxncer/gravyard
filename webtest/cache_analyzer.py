#!/usr/bin/env python3
"""Cache security analyzer: will shared caches retain sensitive responses?

Checks the caching directives on one response and — crucially — whether a
response that sets credentials (cookies) can be stored by shared caches
(proxies, CDNs): that is how one user's authenticated page leaks to another.
With --cookie you can replay an authenticated request from your lab.

AUTHORIZED USE: a GET (or two with --cookie) against targets in scope.

Examples:
    gravyard webtest cache --url https://in-scope.example/account
    gravyard webtest cache --url http://localhost:8080/profile --cookie "session=abc"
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

CDN_HINTS = ("x-cache", "cf-cache-status", "x-varnish", "x-drupal-cache", "age")


def judge(headers: dict, has_credentials: bool) -> tuple[str, str, list[str]]:
    """(verdict, severity, notes) — pure, unit-testable."""
    notes: list[str] = []
    cache_control = headers.get("cache-control", "").lower()
    directives = [d.strip() for d in cache_control.split(",") if d.strip()]
    storeable = "no-store" not in directives and "private" not in directives
    validator = bool(headers.get("etag") or headers.get("last-modified"))
    for hint in CDN_HINTS:
        if headers.get(hint):
            notes.append(f"{hint}: {headers[hint]} — a shared cache processed this response")

    if not storeable:
        return "not cacheable", "ok", notes
    if has_credentials:
        severity = "high" if "no-cache" not in directives and not validator else "medium"
        return "cacheable WITH credentials", severity, notes
    if "public" in directives or validator or "max-age" in " ".join(directives):
        return "cacheable (public content)", "info", notes
    return "unclear — no explicit policy", "low", notes


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True)
    parser.add_argument("--cookie", help="Cookie header value (authenticated replay from your lab)")
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification")


def run(args: argparse.Namespace) -> int:
    headers = {"Cookie": args.cookie} if args.cookie else None
    try:
        response = http_client.request(args.url, headers=headers, insecure=args.insecure,
                                       follow=True)
    except ConnectionError as exc:
        fail(str(exc))
    has_credentials = bool(args.cookie) or bool(response.set_cookies)
    verdict, severity, notes = judge(response.headers, has_credentials)

    record = {
        "url": response.url,
        "status": response.status,
        "verdict": verdict,
        "severity": severity,
        "cache_control": response.header("cache-control") or "-",
        "pragma": response.header("pragma") or "-",
        "expires": response.header("expires") or "-",
        "etag": response.header("etag") or "-",
        "sets_credentials": has_credentials,
        "notes": notes,
    }
    if args.json:
        print(json.dumps(record, indent=2))
    else:
        print(render_record(record))
    if severity == "high":
        warn("authenticated response is cacheable by shared caches — "
             "add Cache-Control: no-store")
        return 1
    success(f"cache posture: {verdict}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "cache",
        parents=[common_flags()],
        help="check caching behavior of a response (sensitive-data caching)",
        description="Cache security analyzer — can shared caches store this response?",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cache",
        description="Cache security analyzer — can shared caches store this response?",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
