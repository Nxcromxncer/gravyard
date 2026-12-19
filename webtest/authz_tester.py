#!/usr/bin/env python3
"""Authorization / IDOR tester: object-level access control with two accounts.

You supply two object URLs (the same kind of object, different owners) and
the credentials of both accounts. The tool builds the full access matrix and
compares:

- anonymous access     any object readable with NO credentials
- cross-account (IDOR) account A can read B's object with the same content
                       B sees

Body comparison is content-hash based, so dynamic noise (dates, CSRF tokens)
does not create false positives. Exit 1 when a boundary is missing.

AUTHORIZED USE: lab apps you run, or targets in your written scope — you
must control BOTH test accounts.

Examples:
    gravyard webtest authz --url-a http://localhost:8080/api/invoice/1 \
        --url-b http://localhost:8080/api/invoice/2 \
        --cred-a "Authorization: Bearer alice-token" \
        --cred-b "Authorization: Bearer bob-token" --anon
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, render_rows, success, warn
from webtest import http_client


def _parse_cred(entry: str) -> dict:
    key, _, value = entry.partition(":")
    if not key.strip() or not value.strip():
        fail(f'--cred must be "Header: value" (got {entry!r})')
    return {key.strip(): value.strip()}


def body_fingerprint(response) -> str:
    return hashlib.sha256(response.body).hexdigest()[:16]


def fetch(url: str, headers: dict, insecure: bool, timeout: float):
    try:
        return http_client.request(url, headers=headers or None, insecure=insecure,
                                   timeout=timeout)
    except ConnectionError as exc:
        fail(str(exc))


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url-a", required=True, help="object URL owned by account A")
    parser.add_argument("--url-b", required=True, help="object URL owned by account B")
    parser.add_argument("--cred-a", default="", help='account A credential, "Header: value"')
    parser.add_argument("--cred-b", default="", help='account B credential, "Header: value"')
    parser.add_argument("--anon", action="store_true", help="also probe with no credentials")
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification")
    parser.add_argument("--timeout", type=float, default=8.0)


def run(args: argparse.Namespace) -> int:
    cred_a = _parse_cred(args.cred_a) if args.cred_a else {}
    cred_b = _parse_cred(args.cred_b) if args.cred_b else {}
    identities = {"A": cred_a, "B": cred_b}
    if args.anon:
        identities["anon"] = {}

    objects = {"A": args.url_a, "B": args.url_b}
    # matrix[(identity, object)] = (status, fingerprint)
    matrix: dict = {}
    for identity, headers in identities.items():
        for obj, url in objects.items():
            response = fetch(url, headers, args.insecure, args.timeout)
            matrix[(identity, obj)] = (response.status, body_fingerprint(response),
                                       response.text[:60])

    rows: list[dict] = []
    for identity in identities:
        for obj in objects:
            status, fingerprint, preview = matrix[(identity, obj)]
            rows.append({"identity": identity, "object": obj.split("?")[0].rsplit("/", 1)[-1],
                         "url": objects[obj], "status": status, "body_fp": fingerprint,
                         "verdict": ""})
    findings: list[dict] = []

    a_on_b = matrix[("A", "B")]
    b_on_b = matrix[("B", "B")]
    if "B" in identities and cred_a:
        if a_on_b[0] == 200 and a_on_b[1] == b_on_b[1]:
            findings.append({"check": "IDOR (cross-account read)", "severity": "high",
                             "evidence": f"account A reads B's object with identical content "
                                         f"({a_on_b[1]})"})
        elif a_on_b[0] == 200:
            findings.append({"check": "cross-account access", "severity": "medium",
                             "evidence": f"account A gets HTTP 200 on B's object but the "
                                         f"content differs — verify scope manually"})

    if "anon" in identities:
        anon_a, anon_b = matrix[("anon", "A")], matrix[("anon", "B")]
        for obj, anon in (("A", anon_a), ("B", anon_b)):
            if anon[0] == 200:
                owner = ("A" if obj == "A" else "B")
                same = anon[1] == matrix[(owner, obj)][1]
                findings.append({"check": "unauthenticated access" + (" (identical content)"
                                     if same else ""), "severity": "critical" if same else "high",
                                 "evidence": f"object {obj} readable with NO credentials "
                                             f"({anon[1]})"})

    summary = {"url_a": args.url_a, "url_b": args.url_b,
               "identities": list(identities), "findings": len(findings)}
    if args.json:
        print(json.dumps({**summary, "matrix": [
            {"identity": r["identity"], "object": r["object"], "url": r["url"],
             "status": r["status"], "body_fp": r["body_fp"]} for r in rows],
            "findings": findings}, indent=2))
    else:
        print(render_record(summary))
        print()
        print(render_rows(rows, columns=["identity", "object", "status", "body_fp"]))
        if findings:
            print()
            print(render_rows(findings, columns=["severity", "check", "evidence"]))
    if findings:
        warn(f"{len(findings)} access-control finding(s) — confirm with real lab accounts")
        return 1
    success("access-control boundaries hold across the matrix")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "authz",
        parents=[common_flags()],
        help="authorization/IDOR tester: object access matrix with two accounts",
        description="Authorization tester — cross-account (IDOR) and unauthenticated access "
        "via a full credential/object matrix.",
        epilog="AUTHORIZED USE: you must control both test accounts. See SCOPE.md.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="authz",
        description="Authorization tester — cross-account (IDOR) and unauthenticated access "
        "via a full credential/object matrix.",
        epilog="AUTHORIZED USE: you must control both test accounts.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
