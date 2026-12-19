#!/usr/bin/env python3
"""XSS detector: reflected injection points via a nonce canary.

Injects a nonce-tagged payload through query parameters and checks where —
and how safely — the input lands in the response:

- unescaped-tag   `<svg ... nonce` appears RAW in the HTML — the classic
                  reflected XSS primitive
- quote-breakout  the nonce lands inside a tag attribute or script string
                  with the surrounding quote unescaped
- escaped         input echoed but HTML-encoded (safe echo — worth knowing)
- absent          no reflection

The probe uses a per-run nonce (no alert() popups, no external callbacks):
it detects server-side reflection only. DOM-based XSS needs JavaScript
execution and is out of scope for this tool.

AUTHORIZED USE: lab apps you run, or targets in your written scope.

Examples:
    gravyard webtest xss --url "http://localhost:8080/hello?name=x"
    gravyard webtest xss --url "http://localhost:8080/hello?name=x" --param name
"""
from __future__ import annotations

import argparse
import html
import json
import secrets
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, render_rows, success, warn
from webtest import http_client


def payloads_for(nonce: str) -> list[tuple[str, str]]:
    """(context, payload) — nonce makes each reflection attributable."""
    return [
        ("tag", f'"><svg/onload={nonce}()>'),
        ("attribute", f'" onmouseover="{nonce}()" data-x="'),
        ("script-string", f'";{nonce}();//'),
        ("plain", nonce),
    ]


def classify_reflection(body: str, nonce: str, payload: str) -> tuple[str, str]:
    """(verdict, evidence) for one reflected response — pure, testable."""
    if "<svg" in body.lower() and nonce.lower() in body.lower():
        return "unescaped-tag", "raw <svg> + nonce in HTML — reflected XSS primitive"
    if html.escape(payload) in body:
        # the escaped echo still contains the raw nonce (function-call text
        # survives encoding) — check it before any quote-context verdict
        return "escaped", "payload echoed HTML-encoded — safe echo"
    if payload[:2] in body and nonce in body:
        return "quote-breakout", "unescaped quote prefix + nonce — attribute/JS breakout"
    if nonce in body:
        return "reflected", "nonce present without injection context"
    return "absent", ""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True,
                        help='endpoint WITH its query string (e.g. "...?name=x")')
    parser.add_argument("--param", help="test one parameter only")
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification")
    parser.add_argument("--timeout", type=float, default=8.0)


def run(args: argparse.Namespace) -> int:
    split = urlsplit(args.url)
    base = urlunsplit((split.scheme, split.netloc, split.path, "", ""))
    params = parse_qsl(split.query, keep_blank_values=True)
    if not params:
        fail('--url must carry a query string, e.g. "...?name=x"')
    if args.param:
        params = [p for p in params if p[0] == args.param]
        if not params:
            fail(f"--param {args.param!r} not present in --url query")

    nonce = f"gravyard{secrets.token_hex(4)}"
    ladder = payloads_for(nonce)
    rows: list[dict] = []
    tested = 0

    for key, _ in params:
        for context, payload in ladder:
            tested += 1
            try:
                response = http_client.request(
                    base + "?" + urlencode([(k, payload if k == key else v)
                                            for k, v in params]),
                    timeout=args.timeout, insecure=args.insecure)
            except ConnectionError as exc:
                fail(str(exc))
            verdict, evidence = classify_reflection(response.text, nonce, payload)
            if verdict not in ("absent", "escaped"):
                rows.append({"param": key, "context": context, "verdict": verdict,
                             "evidence": evidence})
                break  # strongest context found for this param

    summary = {"url": args.url, "params": len(params), "requests": tested,
               "findings": len(rows), "nonce": nonce}
    if args.json:
        print(json.dumps({**summary, "findings": rows}, indent=2))
    else:
        print(render_record(summary))
        if rows:
            print()
            print(render_rows(rows, columns=["verdict", "param", "context", "evidence"]))
    if any(r["verdict"] == "unescaped-tag" for r in rows):
        warn("unescaped tag reflection — build a PoC page and verify in your own browser")
        return 1
    if rows:
        warn(f"{len(rows)} lower-confidence reflection(s) — check the contexts manually")
        return 0
    success("no reflection found (inputs escaped or absent)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "xss",
        parents=[common_flags()],
        help="detect reflected XSS via a nonce canary (tag/attribute/JS contexts)",
        description="Reflected XSS detector — nonce-tagged payloads, raw-echo and "
        "quote-breakout detection. Server-side reflection only (no DOM execution).",
        epilog="AUTHORIZED USE: lab apps you run, or written-permission targets. See SCOPE.md.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="xss",
        description="Reflected XSS detector — nonce-tagged payloads, raw-echo and "
        "quote-breakout detection.",
        epilog="AUTHORIZED USE: lab apps you run, or written-permission targets.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
