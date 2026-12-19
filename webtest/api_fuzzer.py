#!/usr/bin/env python3
"""API fuzzer: malformed-input robustness for REST and GraphQL endpoints.

Sends a bounded battery of malformed bodies against your API and grades
each answer:

- accepted (2xx)   the API swallowed malformed input — schema validation gap
- crashed (5xx)    unhandled exception — robustness bug (the main finding)
- rejected (4xx)   clean validation error — correct behavior

GraphQL mode adds: introspection enabled?, field-suggestion leakage,
malformed query handling.

AUTHORIZED USE: lab apps you run, or targets in your written scope.

Examples:
    gravyard webtest api-fuzz --url http://localhost:8080/api/user \
        --method POST --body '{"id": 1, "name": "x"}'
    gravyard webtest api-fuzz --url http://localhost:8080/graphql --graphql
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

INTROSPECTION_QUERY = {"query": "{ __schema { types { name } } }"}
SUGGESTION_QUERY = {"query": "{ usr { id } }"}  # typo: invites Did-you-mean leakage


def json_mutations(template: dict) -> list[tuple[str, bytes]]:
    """(name, raw body) malformed variants of a JSON template — pure, testable."""
    mutations: list[tuple[str, bytes]] = [
        ("empty-body", b""),
        ("malformed-json", json.dumps(template)[: len(json.dumps(template)) // 2].encode()),
        ("array-instead-object", json.dumps(list(template.values())).encode()),
        ("plain-text", b"this is not json"),
    ]
    for key, value in template.items():
        if isinstance(value, str):
            mutations.append((f"wrong-type:{key}", json.dumps({**template, key: 12345}).encode()))
        elif isinstance(value, (int, float)):
            mutations.append((f"wrong-type:{key}", json.dumps({**template, key: "not-a-number"}).encode()))
        mutations.append((f"null:{key}", json.dumps({**template, key: None}).encode()))
        mutations.append((f"huge:{key}", json.dumps({**template, key: "A" * 10000}).encode()))
    mutations.append(("extra-field", json.dumps({**template, "gravyard_extra": {"x": 1}}).encode()))
    deep: dict = {"leaf": 1}
    for _ in range(120):
        deep = {"n": deep}
    mutations.append(("deep-nesting", json.dumps(deep).encode()))
    return mutations


def judge(status: int) -> tuple[str, str]:
    """(verdict, severity) for one response — pure, testable."""
    if 500 <= status <= 599:
        return "crashed", "high"
    if 200 <= status <= 299:
        return "accepted", "medium"
    return "rejected", "info"


def fuzz_rest(args, template: dict) -> list[dict]:
    rows = []
    for name, raw in json_mutations(template):
        try:
            response = http_client.request(
                args.url, method=args.method, data=raw,
                headers={"Content-Type": "application/json", **dict(args.header)},
                timeout=args.timeout, insecure=args.insecure)
        except ConnectionError as exc:
            fail(str(exc))
        verdict, severity = judge(response.status)
        rows.append({"mutation": name, "status": response.status,
                     "verdict": verdict, "severity": severity,
                     "detail": response.text[:80]})
    return rows


def fuzz_graphql(args) -> list[dict]:
    rows = []
    probes = (
        ("introspection", INTROSPECTION_QUERY),
        ("field-suggestion", SUGGESTION_QUERY),
        ("malformed-query", {"query": "{ __schema {"}),
        ("null-variable", {"query": "query Q($x: String) { __typename }",
                           "variables": {"x": None}}),
        ("huge-variable", {"query": "query Q($x: String) { __typename }",
                           "variables": {"x": "A" * 10000}}),
    )
    for name, payload in probes:
        try:
            response = http_client.request(
                args.url, method="POST", data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json", **dict(args.header)},
                timeout=args.timeout, insecure=args.insecure)
        except ConnectionError as exc:
            fail(str(exc))
        verdict, severity = judge(response.status)
        detail = response.text[:120]
        try:
            parsed = json.loads(response.text)
            errors = " ".join(str(e.get("message", "")) for e in parsed.get("errors", []))
            if "did you mean" in errors.lower():
                severity = "medium"
                detail = f"field suggestions leak schema: {errors[:80]}"
            if name == "introspection" and "__schema" in response.text and not parsed.get("errors"):
                verdict = "introspection-enabled"
                severity = "medium"
        except json.JSONDecodeError:
            pass
        rows.append({"mutation": name, "status": response.status,
                     "verdict": verdict, "severity": severity, "detail": detail})
    return rows


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True)
    parser.add_argument("--method", default="POST", choices=("POST", "PUT", "PATCH"))
    parser.add_argument("--body", default='{"id": 1, "name": "test"}',
                        help='JSON template to mutate (default \'{"id": 1, "name": "test"}\')')
    parser.add_argument("--graphql", action="store_true", help="GraphQL probe battery")
    parser.add_argument("--header", action="append", default=[], metavar="K: V",
                        help="extra headers, repeatable (e.g. auth tokens for your lab)")
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification")
    parser.add_argument("--timeout", type=float, default=8.0)


def run(args: argparse.Namespace) -> int:
    headers: dict[str, str] = {}
    for entry in args.header:
        key, _, value = entry.partition(":")
        if not key.strip() or not value.strip():
            fail(f'--header must be "K: V" (got {entry!r})')
        headers[key.strip()] = value.strip()
    args.header = [(k, v) for k, v in headers.items()]

    if args.graphql:
        rows = fuzz_graphql(args)
    else:
        try:
            template = json.loads(args.body)
        except json.JSONDecodeError as exc:
            fail(f"--body is not valid JSON: {exc}")
        if not isinstance(template, dict):
            fail("--body must be a JSON object")
        rows = fuzz_rest(args, template)

    crashed = [r for r in rows if r["verdict"] == "crashed"]
    accepted = [r for r in rows if r["verdict"] == "accepted"]
    summary = {"url": args.url, "probes": len(rows), "crashed": len(crashed),
               "accepted": len(accepted), "rejected": len(rows) - len(crashed) - len(accepted)}
    if args.json:
        print(json.dumps({**summary, "results": rows}, indent=2))
    else:
        print(render_record(summary))
        print()
        print(render_rows(rows, columns=["severity", "verdict", "mutation", "status", "detail"]))
    if crashed:
        warn(f"{len(crashed)} malformed input(s) caused 5xx responses — robustness bugs")
        return 1
    if accepted:
        warn(f"{len(accepted)} malformed input(s) were ACCEPTED — check schema validation")
        return 0
    success("every malformed probe was cleanly rejected")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "api-fuzz",
        parents=[common_flags()],
        help="malformed-input robustness battery for REST and GraphQL",
        description="API fuzzer — JSON mutation battery + GraphQL introspection/suggestion "
        "probes. 5xx = robustness bug.",
        epilog="AUTHORIZED USE: lab apps you run, or written-permission targets. See SCOPE.md.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="api-fuzz",
        description="API fuzzer — JSON mutation battery + GraphQL introspection/suggestion probes.",
        epilog="AUTHORIZED USE: lab apps you run, or written-permission targets.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
