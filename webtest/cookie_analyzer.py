#!/usr/bin/env python3
"""Session/cookie analyzer: flags, scope and session-cookie hygiene.

Fetches a URL and inspects every Set-Cookie: Secure, HttpOnly, SameSite,
Domain scope, session vs persistent lifetime, and the __Host- prefix rules.
Well-known session-cookie names (PHPSESSID, JSESSIONID, connect.sid, ...)
are recognized so findings can say "this is your session token".

AUTHORIZED USE: one GET against targets in scope.

Examples:
    gravyard webtest cookies --url https://in-scope.example/login
    gravyard webtest cookies --url http://localhost:8080 --insecure --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, render_rows, success, warn
from webtest import http_client

SESSION_NAMES = {
    "phpsessid": "PHP", "jsessionid": "Java", "asp.net_sessionid": "ASP.NET",
    "connect.sid": "Express", "sessionid": "Django", "laravel_session": "Laravel",
    "rack.session": "Rack", "perl_session": "Perl", "coldfusion_cfid": "ColdFusion",
    "auth_token": "generic", "session": "generic", "sid": "generic",
}


def parse_set_cookie(raw: str) -> dict:
    """Split a Set-Cookie header into name, value and attributes."""
    first, *rest = raw.split(";")
    name, _, value = first.partition("=")
    attrs: dict = {}
    for part in rest:
        key, _, val = part.strip().partition("=")
        attrs[key.strip().lower()] = val.strip().lower() if val else True
    return {"name": name.strip(), "value": value.strip(), "attrs": attrs}


def analyze_cookie(cookie: dict, host: str) -> list[tuple[str, str]]:
    """(severity, issue) pairs for one parsed cookie — pure, unit-testable."""
    attrs = cookie["attrs"]
    issues: list[tuple[str, str]] = []
    name = cookie["name"].lower()
    is_session = "expires" not in attrs and "max-age" not in attrs

    if "secure" not in attrs:
        issues.append(("high", "missing Secure — travels over plain HTTP"))
    if "httponly" not in attrs:
        issues.append(("medium", "missing HttpOnly — readable from JavaScript (XSS theft)"))
    samesite = attrs.get("samesite")
    if not samesite:
        issues.append(("medium", "no SameSite — CSRF protection left to browser defaults"))
    elif samesite == "none" and "secure" not in attrs:
        issues.append(("high", "SameSite=None without Secure — browsers reject this cookie"))

    domain = attrs.get("domain")
    if domain:
        domain = domain.lstrip(".")
        if host and host != domain and not host.endswith("." + domain):
            issues.append(("high", f"Domain={domain} does not match host — cookie scoped elsewhere"))
        elif host and host != domain:
            issues.append(("medium", f"Domain={domain} — shared with every sibling subdomain"))

    if name.startswith("__host-"):
        if "secure" not in attrs:
            issues.append(("high", "__Host- prefix requires Secure"))
        if domain:
            issues.append(("high", "__Host- prefix forbids a Domain attribute"))
        if attrs.get("path") != "/":
            issues.append(("high", "__Host- prefix requires Path=/"))

    if is_session and name in SESSION_NAMES:
        issues.append(("info", f"session cookie ({SESSION_NAMES[name]})"))
    return issues


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True)
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification")


def run(args: argparse.Namespace) -> int:
    try:
        response = http_client.request(args.url, insecure=args.insecure, follow=True)
    except ConnectionError as exc:
        fail(str(exc))
    host = urlsplit(response.url).hostname or ""
    if not response.set_cookies:
        warn("no cookies were set — nothing to analyze (try a URL that logs in)")
        print(render_record({"cookies": 0}, fmt="json" if args.json else "table"))
        return 0

    rows = []
    counts = {"high": 0, "medium": 0, "info": 0}
    for raw in response.set_cookies:
        cookie = parse_set_cookie(raw)
        issues = analyze_cookie(cookie, host)
        for severity, _ in issues:
            if severity in counts:
                counts[severity] += 1
        rows.append({
            "cookie": cookie["name"],
            "secure": "yes" if "secure" in cookie["attrs"] else "NO",
            "httponly": "yes" if "httponly" in cookie["attrs"] else "NO",
            "samesite": cookie["attrs"].get("samesite", "-"),
            "issues": "; ".join(f"[{s}] {t}" for s, t in issues) or "none",
        })
    summary = {"url": response.url, "cookies": len(rows), **counts}
    if args.json:
        print(json.dumps({**summary, "details": rows}, indent=2))
    else:
        print(render_record(summary))
        print()
        print(render_rows(rows))
    if counts["high"]:
        warn(f"{counts['high']} high-severity cookie issue(s)")
        return 1
    success(f"no high-severity cookie issues ({counts['medium']} medium)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "cookies",
        parents=[common_flags()],
        help="analyze Set-Cookie flags, scope and session hygiene",
        description="Session/cookie analyzer — Secure/HttpOnly/SameSite, Domain scope, __Host- rules.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cookies",
        description="Session/cookie analyzer — Secure/HttpOnly/SameSite, Domain scope, __Host- rules.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
