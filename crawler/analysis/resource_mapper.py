#!/usr/bin/env python3
"""External resource mapper — third-party scripts, styles, frames and fonts.

One page fetch: every referenced origin (scripts, stylesheets, images,
iframes), grouped and tagged first-party vs third-party against the site's
registrable domain. Counts SRI (integrity=) and crossorigin attributes —
the supply-chain surface of the page.

Passive: one GET.

Examples:
    gravyard crawler resources https://in-scope.example
    gravyard crawler resources https://in-scope.example --json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import note, render_record, render_rows, success

from crawler.core.html_extract import extract_page, resolve_urls
from crawler.core.request_manager import RequestManager
from crawler.core.scope_manager import ScopeManager, registrable_domain
from crawler.core.storage import ResultStore

SRI_RE = re.compile(r'integrity\s*=', re.IGNORECASE)
CROSSORIGIN_RE = re.compile(r'crossorigin(\s*=|\s|>)', re.IGNORECASE)


def map_resources(html: str, page_url: str, registrable: str) -> dict:
    """Group every referenced origin — pure, unit-testable."""
    parsed = extract_page(html)
    buckets = {
        "script": parsed["scripts"],
        "stylesheet": parsed["stylesheets"],
        "image": parsed["images"],
        "iframe": parsed["iframes"],
    }
    origins: dict[str, dict] = {}
    for kind, raw_urls in buckets.items():
        for raw in raw_urls:
            absolute_list = resolve_urls([raw], page_url)
            for absolute in absolute_list:
                host = (urlparse(absolute).hostname or "").lower()
                if not host:
                    continue
                origin = registrable if (host == registrable or
                                         host.endswith(f".{registrable}")) else host
                entry = origins.setdefault(origin, {
                    "origin": origin,
                    "first_party": origin == registrable,
                    "types": {},
                    "resources": [],
                })
                entry["types"][kind] = entry["types"].get(kind, 0) + 1
                entry["resources"].append({"type": kind, "url": absolute})
    # SRI / crossorigin coverage for scripts and styles
    protected = len(SRI_RE.findall(html))
    crossorigins = len(CROSSORIGIN_RE.findall(html))
    third_party = [e for e in origins.values() if not e["first_party"]]
    return {
        "page_url": page_url,
        "registrable_domain": registrable,
        "origin_count": len(origins),
        "third_party_count": len(third_party),
        "sri_attributes": protected,
        "crossorigin_attributes": crossorigins,
        "origins": sorted(origins.values(),
                          key=lambda e: (not e["first_party"],
                                         -sum(e["types"].values()))),
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", help="page URL to map")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--delay", type=float, default=0.5)
    parser.add_argument("--allow-private", action="store_true")
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    seed = args.url if "://" in args.url else f"https://{args.url}"
    scope = ScopeManager([seed], allow_private=args.allow_private)
    registrable = next(iter(scope.domains), "")
    rm = RequestManager(delay=args.delay, timeout=args.timeout, scope=scope)
    try:
        response = rm.get(seed)
    finally:
        rm.close()
    if not response.ok:
        fail(f"fetch failed: {response.error or response.status}")
    results = map_resources(response.text, response.url or seed, registrable)
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        rows = [{
            "origin": e["origin"],
            "first_party": e["first_party"],
            "types": ", ".join(f"{k}:{v}" for k, v in e["types"].items()),
        } for e in results["origins"]]
        print(render_record({k: results[k] for k in
                             ("page_url", "registrable_domain", "origin_count",
                              "third_party_count", "sri_attributes",
                              "crossorigin_attributes")}))
        if rows:
            print()
            print(render_rows(rows))
        if results["third_party_count"] and not results["sri_attributes"]:
            note("third-party resources present without SRI attributes")
    host = urlparse(seed).hostname or seed
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "resources", host, results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "resources",
        parents=[common_flags()],
        help="map external scripts/images/styles/frames by origin",
        description="External resource mapper — third-party supply-chain "
                    "surface of a page, with SRI/crossorigin coverage.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="resources", parents=[common_flags()],
        description="External resource mapper (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
