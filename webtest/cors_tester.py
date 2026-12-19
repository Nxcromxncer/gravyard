#!/usr/bin/env python3
"""CORS misconfiguration tester: who can read this site's responses?

Sends three controlled cross-origin probes and grades the
Access-Control-* answers:

1. GET with Origin: https://evil.example — is the arbitrary origin reflected?
2. GET with Origin: null — do sandboxed/redirected contexts get access?
3. OPTIONS preflight — which methods/headers are opened up?

Reflection + Access-Control-Allow-Credentials: true is the critical combo:
any website can read an authenticated victim's responses.

AUTHORIZED USE: a handful of GET/OPTIONS requests against targets in scope.

Examples:
    gravyard webtest cors --url https://in-scope.example/api
    gravyard webtest cors --url http://localhost:8080/api --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, render_rows, success, warn
from webtest import http_client

EVIL_ORIGIN = "https://evil.example"


def judge(acao: str, acac: str, origin_sent: str) -> tuple[str, str]:
    """(finding, severity) for one probe's answer — pure, unit-testable."""
    if not acao:
        return "no Access-Control-Allow-Origin", "ok"
    if acao.strip() == "*":
        if acac == "true":
            return "wildcard origin with credentials", "medium"  # browsers refuse, others may not
        return "wildcard origin — public data readable from any site", "info"
    if acao.strip() == origin_sent:
        if acac == "true":
            return "arbitrary origin reflected WITH credentials", "high"
        return "arbitrary origin reflected (no credentials)", "medium"
    return f"fixed origin {acao.strip()}", "ok"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True)
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification")
    parser.add_argument("--origin", default=EVIL_ORIGIN, help="attack origin to send")


def run(args: argparse.Namespace) -> int:
    probes = [
        ("GET, arbitrary origin", {"Origin": args.origin}, "GET"),
        ("GET, null origin", {"Origin": "null"}, "GET"),
        ("OPTIONS preflight", {"Origin": args.origin,
                               "Access-Control-Request-Method": "POST",
                               "Access-Control-Request-Headers": "Content-Type"}, "OPTIONS"),
    ]
    rows = []
    for label, headers, method in probes:
        try:
            response = http_client.request(args.url, method=method, headers=headers,
                                           timeout=10, insecure=args.insecure)
        except ConnectionError as exc:
            fail(str(exc))
        acao = response.header("access-control-allow-origin")
        acac = response.header("access-control-allow-credentials").lower()
        finding, severity = judge(acao, acac, args.origin)
        rows.append({
            "probe": label, "status": response.status,
            "acao": acao or "-", "allow_credentials": acac or "-",
            "finding": finding, "severity": severity,
        })

    critical = [r for r in rows if r["severity"] == "high"]
    summary = {"url": response.url, "probes": len(rows),
               "high": len(critical),
               "medium": sum(1 for r in rows if r["severity"] == "medium")}
    if args.json:
        print(json.dumps({**summary, "results": rows}, indent=2))
    else:
        print(render_record(summary))
        print()
        print(render_rows(rows, columns=["probe", "acao", "allow_credentials", "finding", "severity"]))
    if critical:
        warn(f"{len(critical)} HIGH — authenticated cross-origin reads are possible")
        return 1
    success(f"no critical CORS misconfiguration ({summary['medium']} medium)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "cors",
        parents=[common_flags()],
        help="probe Access-Control-* policy for unsafe origin reflection",
        description="CORS misconfiguration tester — origin reflection, null origin, preflight.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cors",
        description="CORS misconfiguration tester — origin reflection, null origin, preflight.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
