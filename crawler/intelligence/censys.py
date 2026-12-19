#!/usr/bin/env python3
"""Censys API wrapper — discover and analyze internet-facing assets.

Actions (official API, basic auth with API ID + secret):
    search <query>    host search, e.g. "services.tls.certificates.leaf_data.subject_dn:*in-scope.example*"
    view <ip>         full host view for one address

Credentials: --api-id/--api-secret, $CENSYS_API_ID + $CENSYS_API_SECRET,
or gravyard.toml [crawler] censys_api_id / censys_api_secret.
https://search.censys.io/account/api

Examples:
    gravyard crawler censys search "in-scope.example" --limit 25
    gravyard crawler censys view 93.184.216.34 --json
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

from crawler.core.storage import ResultStore

BASE = "https://search.censys.io/api/v2"


def credentials(args) -> tuple[str, str] | None:
    api_id = args.api_id or os.environ.get("CENSYS_API_ID") or \
        get_setting("crawler", "censys_api_id")
    secret = args.api_secret or os.environ.get("CENSYS_API_SECRET") or \
        get_setting("crawler", "censys_api_secret")
    return (api_id, secret) if api_id and secret else None


def _request(path: str, auth: tuple[str, str], params: dict | None = None):
    import requests
    response = requests.get(f"{BASE}{path}", params=params or {}, auth=auth,
                            headers={"User-Agent": "gravyard-crawler"},
                            timeout=30)
    if response.status_code == 401:
        raise PermissionError("invalid Censys credentials")
    if response.status_code == 403:
        raise PermissionError("forbidden — your Censys plan may not allow this endpoint")
    if response.status_code == 429:
        raise RuntimeError("rate limited by Censys")
    if not response.ok:
        raise RuntimeError(f"Censys error {response.status_code}: {response.text[:200]}")
    data = response.json()
    if data.get("code") not in (200, None):
        raise RuntimeError(f"Censys error {data.get('code')}: {data.get('status')}")
    return data.get("result", data)


def search(query: str, auth: tuple[str, str], limit: int) -> dict:
    result = _request("/hosts/search", auth, {"q": query, "per_page": min(limit, 100)})
    hosts = (result.get("hits") or [])[:limit]
    trimmed = [{
        "ip": h.get("ip"),
        "name": h.get("name"),
        "services": len(h.get("services") or []),
        "location": ", ".join(filter(None, (
            (h.get("location") or {}).get("city"),
            (h.get("location") or {}).get("country")))),
        "last_seen": h.get("last_seen_at") or h.get("updated_at"),
    } for h in hosts]
    return {"query": query, "total": result.get("total"), "returned": len(trimmed),
            "hosts": trimmed}


def view(ip: str, auth: tuple[str, str]) -> dict:
    result = _request(f"/hosts/{ip}", auth)
    keep = ("ip", "name", "services", "location", "autonomous_system",
            "last_seen_at", "dns")
    return {k: result.get(k) for k in keep if result.get(k) is not None}


def _split_action(args, default: str, actions: tuple[str, ...]) -> tuple[str, str]:
    """Support both `censys <query>` and `censys <action> <query|ip>`."""
    if args.rest is None:
        if args.first in actions:
            return args.first, ""
        return default, args.first or ""
    if args.first not in actions:
        fail(f"unknown action: {args.first} (choose from {', '.join(actions)})")
    return args.first, args.rest


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("first", nargs="?", metavar="action-or-query")
    parser.add_argument("rest", nargs="?", metavar="query-or-ip",
                        help="query/IP when an action is given")
    parser.add_argument("--limit", type=int, default=25)
    parser.add_argument("--api-id", help="or $CENSYS_API_ID / config")
    parser.add_argument("--api-secret", help="or $CENSYS_API_SECRET / config")
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    auth = credentials(args)
    if not auth:
        fail("Censys credentials required: --api-id/--api-secret or "
             "$CENSYS_API_ID/$CENSYS_API_SECRET")
    action, target = _split_action(args, "search", ("search", "view"))
    if not target:
        fail(f"censys {action} needs a query/IP argument")
    try:
        if action == "search":
            results = search(target, auth, args.limit)
        else:
            results = view(target, auth)
    except (PermissionError, RuntimeError, ValueError) as exc:
        fail(f"censys: {exc}")
    results["action"] = action
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    elif action == "search":
        print(render_record({"query": results["query"], "total": results["total"],
                             "returned": results["returned"]}))
        if results["hosts"]:
            print()
            print(render_rows(results["hosts"]))
        else:
            note("no results")
    else:
        summary = {k: results[k] for k in results
                   if k not in ("services", "dns")}
        print(render_record(summary))
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "censys", str(target), results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "censys",
        parents=[common_flags()],
        help="host discovery/analysis via the official Censys API",
        description="Censys wrapper — search/view against the official v2 API.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="censys", parents=[common_flags()],
        description="Censys API wrapper (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
