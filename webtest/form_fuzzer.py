#!/usr/bin/env python3
"""Form/input fuzzer: probe input handling with controlled payloads.

Discovers forms in a page (stdlib HTML parser), then sends a small,
controlled payload list (OWASP-style probes: quote breaks, tag injection,
SQLi probe, traversal, template expressions, 5KB overflow, null byte,
format strings) into every text-like input and grades each reaction:

- reflected-raw     payload markup appears unescaped in the response
- reflected-escaped payload echoed but HTML-encoded (safe echo)
- error-string      backend error text leaked
- status-change     response status differs from the page baseline
- length-delta      response size changed notably (server processed it)

AUTHORIZED USE: lab apps you run, or targets in your written scope.

Examples:
    gravyard webtest fuzz --url http://localhost:8080/form
    gravyard webtest fuzz --url http://localhost:8080/form --input username
    gravyard webtest fuzz --url http://localhost:8080/form --payloads my.txt
"""
from __future__ import annotations

import argparse
import html
import json
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlencode

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, render_rows, success, warn
from webtest import http_client

PAYLOADS = (
    ("tag-injection", '"><svg/onload=gravyardFuzz()>'),
    ("quote-double", '"'),
    ("quote-single", "'"),
    ("sqli-probe", "' OR '1'='1"),
    ("traversal", "../../../../etc/passwd"),
    ("template-expr", "{{7*7}}"),
    ("ssti-expr", "${7*7}"),
    ("overflow-5k", "A" * 5000),
    ("null-byte", "gravyard\x00test"),
    ("format-string", "%s%s%s%n"),
)
ERROR_STRINGS = ("warning:", "error:", "exception", "mysql", "syntax error",
                 "stack trace", "traceback", "failed to open stream")
FUZZABLE_TYPES = {"text", "search", "textarea", "email", "url", "tel", "number", ""}


class FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms: list[dict] = []
        self._current: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._current = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(),
                             "inputs": []}
        elif tag == "input" and self._current is not None:
            self._current["inputs"].append({"name": a.get("name", ""),
                                            "type": (a.get("type") or "text").lower(),
                                            "value": a.get("value", "")})
        elif tag == "textarea" and self._current is not None:
            self._current["inputs"].append({"name": a.get("name", ""), "type": "textarea",
                                            "value": ""})

    def handle_endtag(self, tag):
        if tag == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None


def parse_forms(html_text: str) -> list[dict]:
    """Extract forms with their inputs — pure, testable."""
    parser = FormParser()
    parser.feed(html_text)
    return parser.forms


def classify(payload: str, payload_name: str, response, baseline_status: int,
             baseline_size: int) -> tuple[str, str]:
    """(reaction, evidence) for one fuzzed request — pure, testable."""
    body = response.text
    if payload_name in ("tag-injection",) and "<svg" in body.lower() and "gravyardfuzz" in body.lower():
        return "reflected-raw", "unescaped <svg> markup in response"
    if payload in body and payload_name not in ("overflow-5k",):
        return "reflected-raw", f"payload echoed unescaped ({payload[:24]!r}...)"
    if html.escape(payload) in body:
        return "reflected-escaped", "payload echoed HTML-encoded (safe echo)"
    low = body.lower()
    for needle in ERROR_STRINGS:
        if needle in low:
            line = next(line for line in body.splitlines() if needle in line.lower())
            return "error-string", line.strip()[:80]
    if response.status != baseline_status:
        return "status-change", f"status {baseline_status} -> {response.status}"
    if abs(len(body) - baseline_size) > 50:
        return "length-delta", f"size {baseline_size} -> {len(body)}"
    return "none", ""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True, help="page containing the form(s)")
    parser.add_argument("--input", help="fuzz only this input name")
    parser.add_argument("--payloads", type=Path, help="custom payload file, one per line "
                        "(name:value format, or bare line = payload)")
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification")
    parser.add_argument("--timeout", type=float, default=8.0)


def run(args: argparse.Namespace) -> int:
    try:
        page = http_client.request(args.url, timeout=args.timeout, insecure=args.insecure,
                                   follow=True)
    except ConnectionError as exc:
        fail(str(exc))
    if page.status != 200:
        fail(f"{args.url} returned HTTP {page.status} — need a fetchable page with forms")
    forms = parse_forms(page.text)
    if not forms:
        fail("no forms found on the page")
    if args.payloads:
        if not args.payloads.is_file():
            fail(f"no such payload file: {args.payloads}")
        payloads = []
        for line in args.payloads.read_text(errors="replace").splitlines():
            if not line.strip():
                continue
            if ":" in line and not line.startswith(("http", "/")):
                name, _, value = line.partition(":")
                payloads.append((name.strip(), value))
            else:
                payloads.append(("custom", line))
    else:
        payloads = list(PAYLOADS)

    rows: list[dict] = []
    baseline_status, baseline_size = page.status, len(page.body)
    request_count = 0

    for index, form in enumerate(forms):
        action = urljoin(args.url, form["action"]) if form["action"] else args.url
        method = "POST" if form["method"] == "post" else "GET"
        text_inputs = [i for i in form["inputs"]
                       if i["type"] in FUZZABLE_TYPES and i["name"]
                       and (not args.input or i["name"] == args.input)]
        if not text_inputs:
            continue
        for target in text_inputs:
            baseline_body = {i["name"]: i["value"] for i in form["inputs"]}
            for payload_name, payload in payloads:
                data = {**baseline_body, target["name"]: payload}
                request_count += 1
                try:
                    response = http_client.request(
                        action, method=method,
                        data=urlencode(data),
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                        timeout=args.timeout, insecure=args.insecure)
                except ConnectionError as exc:
                    fail(str(exc))
                reaction, evidence = classify(payload, payload_name, response,
                                              baseline_status, baseline_size)
                if reaction != "none":
                    rows.append({"form": f"#{index} {action}", "input": target["name"],
                                 "payload": payload_name, "reaction": reaction,
                                 "evidence": evidence})

    summary = {"url": args.url, "forms": len(forms), "requests": request_count,
               "reactions": len(rows)}
    if args.json:
        print(json.dumps({**summary, "findings": rows}, indent=2))
    else:
        print(render_record(summary))
        if rows:
            print()
            print(render_rows(rows, columns=["reaction", "input", "payload", "evidence"]))
    if any(r["reaction"] == "reflected-raw" for r in rows):
        warn("raw markup reflected — manual XSS verification warranted (see: xss tool)")
    if rows:
        return 1
    success("no notable reactions — input handling looks tight")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "fuzz",
        parents=[common_flags()],
        help="fuzz discovered form inputs with controlled payloads",
        description="Form/input fuzzer — controlled OWASP-style payloads, reaction triage.",
        epilog="AUTHORIZED USE: lab apps you run, or written-permission targets. See SCOPE.md.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="fuzz",
        description="Form/input fuzzer — controlled OWASP-style payloads, reaction triage.",
        epilog="AUTHORIZED USE: lab apps you run, or written-permission targets.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
