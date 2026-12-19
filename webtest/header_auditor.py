#!/usr/bin/env python3
"""HTTP header auditor: missing and insecure security headers.

Fetches one URL and grades the security-relevant response headers:
Content-Security-Policy, HSTS, X-Content-Type-Options, X-Frame-Options /
frame-ancestors, Referrer-Policy, Permissions-Policy — plus information
leaks (exact Server/X-Powered-By versions) and cacheability of
credential-bearing responses.

Exit code 1 when any HIGH finding exists — usable in CI over your own apps.

AUTHORIZED USE: one GET against targets in scope.

Examples:
    gravyard webtest headers --url https://in-scope.example
    gravyard webtest headers --url http://localhost:8080 --insecure --json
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
from core.output import fail, render_record, render_rows, success, warn
from webtest import http_client


def _directives(csp_value: str) -> list[str]:
    return [d.split(";", 1)[0].strip().lower() for d in csp_value.split(",")]


def audit(headers: dict, set_cookies: list[str], is_https: bool) -> list[dict]:
    """Grade the response headers — pure, unit-testable. Returns finding rows."""
    rows: list[dict] = []

    def add(header: str, status: str, severity: str, detail: str) -> None:
        rows.append({"header": header, "status": status, "severity": severity, "detail": detail})

    csp = headers.get("content-security-policy", "")
    if not csp:
        add("content-security-policy", "missing", "high",
            "no CSP — XSS has no structural mitigation")
    else:
        weak_bits = [w for w in ("unsafe-inline", "unsafe-eval") if w in csp.lower()]
        if weak_bits:
            add("content-security-policy", "weak", "medium",
                f"CSP contains {', '.join(weak_bits)} — weakens XSS protection")
        else:
            add("content-security-policy", "present", "ok", "policy set")

    hsts = headers.get("strict-transport-security", "")
    if not is_https:
        add("strict-transport-security", "n/a", "info",
            "HSTS only applies to HTTPS responses")
    elif not hsts:
        add("strict-transport-security", "missing", "high",
            "no HSTS — downgrade/stripping attacks remain possible")
    else:
        max_age = re.search(r"max-age=(\d+)", hsts)
        age = int(max_age.group(1)) if max_age else 0
        if age < 15552000:  # 180 days, OWASP recommendation
            add("strict-transport-security", "weak", "medium",
                f"max-age {age}s < 180 days")
        else:
            add("strict-transport-security", "present", "ok", f"max-age {age}s")

    xcto = headers.get("x-content-type-options", "").lower()
    if xcto != "nosniff":
        add("x-content-type-options", "missing" if not xcto else "weak", "medium",
            "browsers may MIME-sniff responses into scripts")

    xfo = headers.get("x-frame-options", "").lower()
    csp_fo = any(d.startswith("frame-ancestors") for d in _directives(csp))
    if xfo in ("deny", "sameorigin") or csp_fo:
        add("x-frame-options", "present", "ok", "framing restricted")
    else:
        add("x-frame-options", "missing", "medium",
            "page can be framed — clickjacking (see: clickjacking tool)")

    referrer = headers.get("referrer-policy", "").lower()
    if not referrer:
        add("referrer-policy", "missing", "low",
            "default referrer leaks full URLs cross-origin")
    elif "unsafe-url" in referrer:
        add("referrer-policy", "weak", "medium", "unsafe-url sends full URLs everywhere")
    else:
        add("referrer-policy", "present", "ok", referrer)

    if not headers.get("permissions-policy"):
        add("permissions-policy", "missing", "info",
            "no Permissions-Policy — camera/mic/geolocation not explicitly restricted")

    server = headers.get("server", "")
    if server and re.search(r"\d+\.\d+", server):
        add("server", "info-leak", "low", f"exact version exposed: {server}")
    powered = headers.get("x-powered-by", "")
    if powered:
        add("x-powered-by", "info-leak", "low", f"stack exposed: {powered}")

    if set_cookies and "no-store" not in headers.get("cache-control", ""):
        add("cache-control", "weak", "medium",
            "response sets cookies but is cacheable — shared caches may retain "
            "authenticated pages (see: cache tool)")

    acao = headers.get("access-control-allow-origin", "")
    if acao and headers.get("access-control-allow-credentials", "").lower() == "true":
        add("access-control-allow-origin", "misconfigured", "high",
            f"credentials allowed for origin {acao!r} (see: cors tool)")
    return rows


SEVERITY_ORDER = ("high", "medium", "low", "info")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True)
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification")


def run(args: argparse.Namespace) -> int:
    try:
        response = http_client.request(args.url, insecure=args.insecure, follow=True)
    except ConnectionError as exc:
        fail(str(exc))
    is_https = response.url.lower().startswith("https")
    rows = audit(response.headers, response.set_cookies, is_https)
    rows.sort(key=lambda r: SEVERITY_ORDER.index(r["severity"])
              if r["severity"] in SEVERITY_ORDER else 99)

    counts = {s: sum(1 for r in rows if r["severity"] == s) for s in SEVERITY_ORDER}
    summary = {"url": response.url, "status": response.status, **{f"{s}": counts[s] for s in SEVERITY_ORDER}}
    if args.json:
        print(json.dumps({**summary, "findings": rows}, indent=2))
    else:
        print(render_record(summary))
        print()
        print(render_rows(rows, columns=["severity", "status", "header", "detail"]))
    if counts["high"]:
        warn(f"{counts['high']} HIGH finding(s) — see rows above")
        return 1
    success(f"no high-severity header findings ({counts['medium']} medium, {counts['low']} low)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "headers",
        parents=[common_flags()],
        help="audit security response headers (CSP, HSTS, framing, leaks, cache)",
        description="Grade the security-relevant HTTP response headers of one URL.",
        epilog="Exit code 1 when HIGH findings exist — usable as a CI gate on your own apps.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="headers",
        description="Grade the security-relevant HTTP response headers of one URL.",
        epilog="Exit code 1 when HIGH findings exist — usable as a CI gate on your own apps.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
