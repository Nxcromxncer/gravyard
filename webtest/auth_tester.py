#!/usr/bin/env python3
"""Authentication tester: login workflow weaknesses.

Sends a small matrix of login attempts against one endpoint and grades the
answers:

- username enumeration  valid-user+wrong-password and no-such-user+wrong-
                        password produce different status/size/message
- timing enumeration    the valid-user path takes measurably longer
- empty credentials     blank username/password accepted
- cleartext credentials login form on plain http:// — password travels raw
- password echo         the submitted password appears in the response body

AUTHORIZED USE: lab apps you run, or targets in your written scope.

Examples:
    gravyard webtest auth --url http://localhost:8080/login \
        --username admin --password wrongpass
    gravyard webtest auth --url http://localhost:8080/login \
        --username admin --password wrongpass --user-field user --pass-field pass
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, render_rows, success, warn
from webtest import http_client


def attempt(url: str, user_field: str, pass_field: str, username: str, password: str,
            insecure: bool, timeout: float):
    started = time.monotonic()
    response = http_client.request(
        url, method="POST",
        data=f"{user_field}={username}&{pass_field}={password}".encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=timeout, insecure=insecure)
    return response, time.monotonic() - started


def messages_differ(a, b) -> bool:
    if a.status != b.status:
        return True
    if abs(len(a.body) - len(b.body)) > 16:
        return True
    return a.text.strip() != b.text.strip()


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True, help="login endpoint (POST target)")
    parser.add_argument("--username", required=True, help="a username you know exists")
    parser.add_argument("--password", default="gravyard-wrong-pass",
                        help="a password that should be wrong (default: gibberish)")
    parser.add_argument("--user-field", default="username")
    parser.add_argument("--pass-field", default="password")
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification")
    parser.add_argument("--timeout", type=float, default=8.0)


def run(args: argparse.Namespace) -> int:
    rows: list[dict] = []
    insecure = args.insecure
    is_https = urlsplit(args.url).scheme == "https"

    # baseline pair: known user vs unknown user, same wrong password
    known, known_time = attempt(args.url, args.user_field, args.pass_field,
                                args.username, args.password, insecure, args.timeout)
    unknown, unknown_time = attempt(args.url, args.user_field, args.pass_field,
                                    "gravyard-no-such-user-xyz", args.password,
                                    insecure, args.timeout)
    if messages_differ(known, unknown):
        rows.append({"check": "username-enumeration", "severity": "high",
                     "evidence": f"known user -> {known.status}/{len(known.body)}B "
                                 f"{known.text.strip()[:40]!r}; unknown user -> "
                                 f"{unknown.status}/{len(unknown.body)}B "
                                 f"{unknown.text.strip()[:40]!r}"})
    delta = known_time - unknown_time
    if abs(delta) > 0.5:
        rows.append({"check": "timing-enumeration", "severity": "info",
                     "evidence": f"known user took {known_time:.2f}s vs "
                                 f"{unknown_time:.2f}s ({delta:+.2f}s)"})

    # empty credentials
    empty, _ = attempt(args.url, args.user_field, args.pass_field, "", "", insecure, args.timeout)
    if empty.status in (200, 301, 302) and empty.status != known.status:
        rows.append({"check": "empty-credentials", "severity": "high",
                     "evidence": f"blank login accepted with HTTP {empty.status}"})
    elif empty.status in (200, 301, 302):
        rows.append({"check": "empty-credentials", "severity": "medium",
                     "evidence": f"blank login returned HTTP {empty.status} — verify it is a redirect to an error"})

    # cleartext transport
    if not is_https:
        rows.append({"check": "cleartext-credentials", "severity": "high",
                     "evidence": "login form is served over plain http:// — "
                                 "credentials travel unencrypted"})

    # password echoed back
    if args.password and args.password in known.text:
        rows.append({"check": "password-echo", "severity": "medium",
                     "evidence": "submitted password appears in the response body"})

    summary = {"url": args.url, "checks": len(rows),
               "high": sum(1 for r in rows if r["severity"] == "high")}
    if args.json:
        print(json.dumps({**summary, "findings": rows}, indent=2))
    else:
        print(render_record(summary))
        if rows:
            print()
            print(render_rows(rows, columns=["severity", "check", "evidence"]))
    if summary["high"]:
        warn(f"{summary['high']} HIGH authentication finding(s)")
        return 1
    success("no high-severity authentication findings")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "auth",
        parents=[common_flags()],
        help="authentication tester: enumeration, empty creds, cleartext, password echo",
        description="Login workflow tester — username enumeration, timing, empty credentials, "
        "cleartext transport, password echo.",
        epilog="AUTHORIZED USE: lab apps you run, or written-permission targets. See SCOPE.md.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="auth",
        description="Login workflow tester — username enumeration, timing, empty credentials, "
        "cleartext transport, password echo.",
        epilog="AUTHORIZED USE: lab apps you run, or written-permission targets.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
