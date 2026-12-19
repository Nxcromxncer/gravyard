#!/usr/bin/env python3
"""Breach exposure checker — via the authorized HaveIBeenPwned API paths.

Three modes, all official-API:

- ``--email you@example.com`` — breaches for ONE address you are authorized
  to check (your own, or a target owner's during an engagement)
- ``--domain example.com`` — breached addresses on a domain, which the HIBP
  API only serves for domains VERIFIED as yours on the dashboard (403 otherwise)
- ``--breach Adobe`` — public metadata about a single breach (no auth)

This tool never touches password endpoints and never retrieves or displays
passwords — the point is exposure awareness for your own assets.

Requires an HIBP API key: --api-key, $HIBP_API_KEY, or gravyard.toml
[crawler] hibp_api_key. Get one at https://haveibeenpwned.com/API/Key.

Examples:
    gravyard crawler breach --email me@mydomain.example --api-key $HIBP_API_KEY
    gravyard crawler breach --domain mydomain.example
    gravyard crawler breach --breach Adobe
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.config import get_setting
from core.output import fail, note, render_record, render_rows, success

from crawler.core.request_manager import RequestManager
from crawler.core.storage import ResultStore

BASE = "https://haveibeenpwned.com/api/v3"


def _key(args) -> str | None:
    return args.api_key or os.environ.get("HIBP_API_KEY") or \
        get_setting("crawler", "hibp_api_key")


def _get(path: str, api_key: str | None) -> dict | list:
    headers = {"User-Agent": "gravyard-crawler"}
    if api_key:
        headers["hibp-api-key"] = api_key
    rm = RequestManager(timeout=20.0, max_retries=0)
    try:
        response = rm.get(BASE + path, headers=headers)
    finally:
        rm.close()
    if response.status == 404:
        return {"not_found": True}
    if not response.ok:
        detail = {400: "bad request", 401: "unauthorized — check the API key",
                  403: "forbidden — key lacks access, or the domain is not "
                       "verified in your HIBP dashboard"}.get(response.status,
                                                              response.error or f"HTTP {response.status}")
        raise PermissionError(detail)
    try:
        return response.json()
    except ValueError as exc:
        raise ValueError(f"HIBP returned non-JSON: {exc}") from exc


def check_email(email: str, api_key: str) -> list[dict]:
    data = _get(f"/breachedaccount/{email}", api_key)
    if data.get("not_found"):
        return []
    if not isinstance(data, list):
        raise ValueError(f"unexpected HIBP response shape: {type(data).__name__}")
    return data


def check_domain(domain: str, api_key: str) -> dict:
    """Breached addresses grouped per breach for a VERIFIED domain."""
    data = _get(f"/breacheddomain/{domain}", api_key)
    if data.get("not_found"):
        return {}
    if not isinstance(data, dict):
        raise ValueError("unexpected HIBP response shape")
    return data  # {BreachName: {aliases: [...], description: {...}}}


def breach_detail(name: str) -> dict:
    data = _get(f"/breach/{name}", None)
    if data.get("not_found"):
        raise ValueError(f"unknown breach: {name}")
    keep = ("Name", "Title", "Domain", "BreachDate", "AddedDate", "PwnCount",
            "Description", "DataClasses", "IsVerified", "IsSensitive")
    return {k: data.get(k) for k in keep if k in data}


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--email", help="one address you are authorized to check")
    parser.add_argument("--domain",
                        help="domain verified in your HIBP dashboard")
    parser.add_argument("--breach", help="public metadata for one breach name")
    parser.add_argument("--api-key", help="HIBP key (or $HIBP_API_KEY / config)")
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    chosen = [flag for flag in (args.email, args.domain, args.breach) if flag]
    if len(chosen) != 1:
        fail("choose exactly one of --email, --domain, --breach")
    api_key = _key(args)
    if args.breach:
        record = breach_detail(args.breach)
        results = {"mode": "breach-detail", "breach": record}
        if args.json:
            print(json.dumps(results, indent=2, default=str))
        else:
            print(render_record(record))
    elif args.email:
        if not api_key:
            fail("HIBP API key required for account search: --api-key or $HIBP_API_KEY")
        breaches = check_email(args.email, api_key)
        results = {
            "mode": "email",
            "email": args.email,
            "breach_count": len(breaches),
            "breaches": [{
                "name": b.get("Name"), "date": b.get("BreachDate"),
                "data_classes": b.get("DataClasses"),
            } for b in breaches],
        }
        if args.json:
            print(json.dumps(results, indent=2, default=str))
        else:
            print(render_record({"email": args.email,
                                 "breach_count": results["breach_count"]}))
            if breaches:
                print()
                print(render_rows(results["breaches"]))
            else:
                note("no breaches found for this address")
    else:
        if not api_key:
            fail("HIBP API key required for domain search: --api-key or $HIBP_API_KEY")
        data = check_domain(args.domain, api_key)
        results = {
            "mode": "domain",
            "domain": args.domain,
            "breaches": sorted(data.keys()),
            "breach_count": len(data),
            "detail": {name: {"exposed_addresses": sum(
                len(v.get("aliases", [])) for v in [values])}
                for name, values in list(data.items())[:20]},
        }
        if args.json:
            print(json.dumps(results, indent=2, default=str))
        else:
            print(render_record({"domain": args.domain,
                                 "breaches_affecting_domain": results["breach_count"]}))
            if data:
                print()
                print(render_rows([{"breach": name} for name in results["breaches"]]))
                note("per-address detail written to the saved JSON "
                     "(addresses are your own verified-domain data)")
    target = args.domain or args.email or args.breach
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "breach", str(target), results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "breach",
        parents=[common_flags()],
        help="breach exposure via HIBP API (authorized paths, no passwords)",
        description="Breach/leak checker — HIBP account search (authorized "
                    "addresses), verified-domain search, breach metadata. "
                    "Never touches password endpoints.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="breach", parents=[common_flags()],
        description="Breach exposure checker (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
