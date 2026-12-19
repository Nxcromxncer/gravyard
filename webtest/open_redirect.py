#!/usr/bin/env python3
"""Open-redirect detector: does this app redirect to attacker-controlled hosts?

Sends a small ladder of redirect payloads through candidate query parameters
and inspects where the app actually sends the user — the Location header,
a meta-refresh tag, or client-side JavaScript.

Payload ladder covers the classic bypass shapes: full URL, protocol-relative
(//host), backslash (/\host — legacy browsers normalize it), and
single/double URL-encoded slashes.

The canary is a reserved domain (default gravyard-canary.invalid): if it
appears anywhere in the redirect target, the app relayed the redirect —
no packets ever go to the canary itself.

AUTHORIZED USE: lab apps you run, or targets in your written scope.

Examples:
    gravyard webtest redirect --url http://localhost:8080/go
    gravyard webtest redirect --url http://localhost:8080/login --param next
    gravyard webtest redirect --url http://localhost:8080 --canary evil.lab
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success, warn
from webtest import http_client

DEFAULT_PARAMS = ("url", "redirect", "redirect_uri", "redirect_url", "return", "return_url",
                  "returnto", "return_to", "next", "goto", "go", "dest", "destination",
                  "target", "link", "continue", "forward", "out", "r", "u", "to", "view",
                  "window", "callback", "returnpath")
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
META_RE = re.compile(r"http-equiv=[\"']?refresh[\"']?[^>]*?url=([^\"'>\s]+)", re.IGNORECASE)
JS_RE = re.compile(r"location\.(?:href|replace|assign)\s*[=(]\s*[\"']?([^\"'>\)\s]+)", re.IGNORECASE)


def payload_ladder(canary: str) -> list[tuple[str, str]]:
    """(name, raw query value) — raw values are sent as-is (pre-encoded)."""
    return [
        ("absolute-url", f"https://{canary}/pwn"),
        ("protocol-relative", f"//{canary}/pwn"),
        ("backslash", f"/\\{canary}/pwn"),
        ("single-encoded", f"%2F%2F{canary}%2Fpwn"),
        ("double-encoded", f"%252F%252F{canary}%252Fpwn"),
    ]


def is_canary_redirect(location: str, canary: str) -> bool:
    """True when the canary domain shows up in the redirect target — pure."""
    if not location:
        return False
    return canary.lower() in unquote(location).lower()


def client_side_redirects(body: str, canary: str) -> list[str]:
    """Canary occurrences in meta-refresh / JS redirect sinks — pure."""
    hits = []
    for pattern, kind in ((META_RE, "meta-refresh"), (JS_RE, "javascript")):
        if any(canary.lower() in unquote(match.group(1)).lower() for match in pattern.finditer(body)):
            hits.append(kind)
    return hits


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True, help="endpoint carrying the redirect parameter")
    parser.add_argument("--param", help="test this single parameter (default: built-in list)")
    parser.add_argument("--canary", default="gravyard-canary.invalid",
                        help="reserved domain used as the redirect target (never contacted)")
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification")
    parser.add_argument("--timeout", type=float, default=8.0)


def run(args: argparse.Namespace) -> int:
    base = args.url.split("?", 1)[0]
    params = (args.param,) if args.param else DEFAULT_PARAMS
    if not args.param:
        note(f"probing {len(DEFAULT_PARAMS)} candidate parameters — pass --param to test one precisely")
    ladder = payload_ladder(args.canary)
    rows: list[dict] = []

    for param in params:
        confirmed = False
        for name, raw in ladder:
            url = f"{base}?{param}={raw}"
            try:
                response = http_client.request(url, timeout=args.timeout, insecure=args.insecure)
            except ConnectionError as exc:
                fail(str(exc))
            location = response.header("location")
            if response.status in REDIRECT_STATUSES and is_canary_redirect(location, args.canary):
                rows.append({"param": param, "payload": name, "via": "Location header",
                             "redirects_to": unquote(location)})
                confirmed = True
                break  # this param is confirmed; skip remaining payloads
            for kind in client_side_redirects(response.text, args.canary):
                rows.append({"param": param, "payload": name, "via": f"client-side ({kind})",
                             "redirects_to": args.canary})
                confirmed = True
            if response.status in REDIRECT_STATUSES and location:
                note(f"{param}={name} -> redirects to {unquote(location)[:80]!r} (internal/safe)")
        if confirmed:
            break  # first vulnerable parameter is enough for the report

    summary = {"url": base, "params_tested": len(params), "findings": len(rows),
               "canary": args.canary,
               "note": "the canary domain is reserved and never contacted"}
    if args.json:
        print(json.dumps({**summary, "findings": rows}, indent=2))
    else:
        print(render_record(summary))
        if rows:
            print()
            print(render_rows(rows, columns=["param", "payload", "via", "redirects_to"]))
    if rows:
        warn(f"{len(rows)} open-redirect finding(s) — craft the lure and test on your own users")
        return 1
    success("no open redirect found across the payload ladder")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "redirect",
        parents=[common_flags()],
        help="detect open redirects via a bypass payload ladder",
        description="Open-redirect detector — Location header, meta-refresh and JS sinks, "
        "with encoded/protocol-relative bypasses. Canary is a reserved domain, never contacted.",
        epilog="AUTHORIZED USE: lab apps you run, or written-permission targets. See SCOPE.md.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="redirect",
        description="Open-redirect detector — Location header, meta-refresh and JS sinks, "
        "with encoded/protocol-relative bypasses.",
        epilog="AUTHORIZED USE: lab apps you run, or written-permission targets.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
