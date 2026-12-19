#!/usr/bin/env python3
"""Clickjacking tester: can this page be framed underneath an attacker's UI?

Checks X-Frame-Options and the CSP frame-ancestors directive on one URL,
then renders a verdict. With --poc FILE it also writes a harmless local
HTML file that frames the target — open it in your own browser against your
own app to see the overlap problem with your eyes.

AUTHORIZED USE: one GET against targets in scope; the PoC file is for your
lab.

Examples:
    gravyard webtest clickjacking --url https://in-scope.example/settings
    gravyard webtest clickjacking --url http://localhost:8080/transfer --poc poc.html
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

POC_TEMPLATE = """<!doctype html>
<html>
<head><title>gravyard clickjacking PoC (local, harmless)</title></head>
<body style="font-family: sans-serif">
<h1>Clickjacking proof-of-concept</h1>
<p>This page frames <code>{url}</code> at opacity {opacity}.
Open this file in your own browser against your own application.
The outer buttons are aligned over the framed page — a victim's clicks
land on the hidden frame instead.</p>
<button style="position:absolute;left:40px;top:180px;z-index:2">Click me for a prize</button>
<iframe src="{url}" width="800" height="500"
        style="opacity:{opacity};position:absolute;left:0;top:120px;border:1px solid red"></iframe>
</body>
</html>
"""


def judge(xfo: str, csp: str) -> tuple[str, str, str]:
    """(verdict, severity, reason) from the two anti-framing headers — pure."""
    xfo = xfo.strip().lower()
    frame_ancestors = ""
    for directive in csp.lower().split(";"):
        parts = directive.strip().split()
        if parts and parts[0] == "frame-ancestors":
            # CSP source lists quote 'self'/'none' — compare unquoted
            frame_ancestors = " ".join(p.strip("'\"") for p in parts[1:])
    if "none" in frame_ancestors.split() or "self" in frame_ancestors.split():
        return "protected", "ok", f"CSP frame-ancestors {frame_ancestors!r} restricts embedding"
    if xfo in ("deny", "sameorigin"):
        return "protected", "ok", f"X-Frame-Options: {xfo}"
    if xfo.startswith("allow-from"):
        return "partial", "low", f"{xfo} — obsolete header form, modern browsers ignore it"
    if frame_ancestors:
        return "partial", "low", f"frame-ancestors {frame_ancestors!r} allows some origins"
    return "embeddable", "high", "no X-Frame-Options and no frame-ancestors — the page can be framed"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True)
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification")
    parser.add_argument("--poc", type=Path, help="write a local PoC HTML file framing the URL")
    parser.add_argument("--opacity", default="0.02", help="PoC iframe opacity (default 0.02)")


def run(args: argparse.Namespace) -> int:
    try:
        response = http_client.request(args.url, insecure=args.insecure, follow=True)
    except ConnectionError as exc:
        fail(str(exc))
    verdict, severity, reason = judge(response.header("x-frame-options"),
                                      response.header("content-security-policy"))
    record = {"url": response.url, "verdict": verdict,
              "x_frame_options": response.header("x-frame-options") or "-",
              "frame_ancestors": "-", "severity": severity, "reason": reason}
    for directive in response.header("content-security-policy").split(";"):
        if directive.strip().lower().startswith("frame-ancestors"):
            record["frame_ancestors"] = directive.strip()

    if args.poc:
        args.poc.write_text(POC_TEMPLATE.format(url=response.url, opacity=args.opacity),
                            encoding="utf-8")
        record["poc_written"] = str(args.poc)

    if args.json:
        print(json.dumps(record, indent=2))
    else:
        print(render_record(record))
    if severity == "high":
        warn("page is frameable — craft the lure UI and test on your own users/lab")
        return 1
    success(f"framing restricted ({reason})")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "clickjacking",
        parents=[common_flags()],
        help="check frame-embedding restrictions, optionally emit a local PoC",
        description="Clickjacking tester — X-Frame-Options / frame-ancestors verdict plus local PoC.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="clickjacking",
        description="Clickjacking tester — X-Frame-Options / frame-ancestors verdict plus local PoC.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
