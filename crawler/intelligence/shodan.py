#!/usr/bin/env python3
"""Shodan API wrapper — search exposed internet services (official API).

Actions:
    search <query>    search Shodan's index (uses query credits)
    host <ip>         everything Shodan knows about one host
    info              your API plan and remaining query credits

API key: --api-key, $SHODAN_API_KEY, or gravyard.toml [crawler]
shodan_api_key. https://account.shodan.io/keys

Examples:
    gravyard crawler shodan search "hostname:in-scope.example"
    gravyard crawler shodan host 93.184.216.34 --json
    gravyard crawler shodan info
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

BASE = "https://api.shodan.io"


def api_key(args) -> str | None:
    return args.api_key or os.environ.get("SHODAN_API_KEY") or \
        get_setting("crawler", "shodan_api_key")


def _request(path: str, key: str, params: dict | None = None):
    import requests
    response = requests.get(
        f"{BASE}{path}", params={"key": key, **(params or {})},
        headers={"User-Agent": "gravyard-crawler"}, timeout=30)
    if response.status_code == 401:
        raise PermissionError("invalid Shodan API key")
    if response.status_code == 403:
        raise PermissionError("access denied — your plan may not allow this endpoint")
    if response.status_code == 429:
        raise RuntimeError("rate limited / out of query credits")
    if not response.ok:
        raise RuntimeError(f"Shodan error {response.status_code}: {response.text[:200]}")
    return response.json()


def search(query: str, key: str, limit: int) -> dict:
    data = _request("/shodan/host/search", key, {"query": query})
    matches = data.get("matches") or []
    trimmed = [{
        "ip": m.get("ip_str"), "port": m.get("port"),
        "transport": m.get("transport"), "org": m.get("org"),
        "isp": m.get("isp"), "hostnames": (m.get("hostnames") or [])[:3],
        "product": m.get("product"), "version": m.get("version"),
        "location": ", ".join(filter(None, (
            m.get("city"), m.get("country_name")))),
        "timestamp": m.get("timestamp"),
    } for m in matches[:limit]]
    return {"query": query, "total": data.get("total"), "returned": len(trimmed),
            "matches": trimmed}


def host(ip: str, key: str) -> dict:
    data = _request(f"/shodan/host/{ip}", key)
    keep = ("ip_str", "org", "isp", "os", "hostnames", "domains", "ports",
            "country_name", "city", "last_update")
    return {k: data.get(k) for k in keep if data.get(k) is not None}


def info(key: str) -> dict:
    return _request("/api-info", key)


def _split_action(args, default: str, actions: tuple[str, ...]) -> tuple[str, str]:
    """Support both `shodan <query>` and `shodan <action> <query|ip>`."""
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
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--api-key", help="or $SHODAN_API_KEY / config")
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    key = api_key(args)
    if not key:
        fail("Shodan API key required: --api-key or $SHODAN_API_KEY")
    action, target = _split_action(args, "search", ("search", "host", "info"))
    if action in ("search", "host") and not target:
        fail(f"shodan {action} needs a query/IP argument")
    try:
        if action == "search":
            results = search(target, key, args.limit)
        elif action == "host":
            results = host(target, key)
        else:
            results = info(key)
    except (PermissionError, RuntimeError, ValueError) as exc:
        fail(f"shodan: {exc}")
    results["action"] = action
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    elif action == "search":
        print(render_record({"query": results["query"], "total": results["total"],
                             "returned": results["returned"]}))
        if results["matches"]:
            print()
            print(render_rows(results["matches"]))
        else:
            note("no results")
    elif action == "host":
        print(render_record(results))
    else:
        print(render_record(results))
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "shodan", str(target or "account"), results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "shodan",
        parents=[common_flags()],
        help="search exposed services via the official Shodan API",
        description="Shodan wrapper — search/host/info against the official "
                    "API with your own key.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="shodan", parents=[common_flags()],
        description="Shodan API wrapper (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
