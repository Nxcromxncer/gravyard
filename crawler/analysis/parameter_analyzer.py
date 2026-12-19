#!/usr/bin/env python3
"""URL parameter analyzer — query-string parameters and how they are used.

Aggregates query parameters across a page and its links: which parameters
appear, how often, on which URLs. Parameters named like url/redirect/file/
path/template are flagged — they are the classic open-redirect, SSRF and
LFI candidate sinks you then test carefully INSIDE an authorized engagement.

Discovery only: nothing is ever injected by this tool.

Examples:
    gravyard crawler params https://in-scope.example --depth 1
    gravyard crawler params https://in-scope.example/search?q=x --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import note, render_record, render_rows, success, warn

from crawler.core.html_extract import extract_page, is_html_content_type
from crawler.core.request_manager import RequestManager
from crawler.core.scope_manager import ScopeManager
from crawler.core.storage import ResultStore
from crawler.engine.url_manager import normalize

INTERESTING_RE = (
    "url", "uri", "redirect", "return", "next", "goto", "dest", "continue",
    "callback", "file", "path", "dir", "doc", "template", "include", "page",
    "id", "user", "admin", "debug", "test", "token", "exec", "cmd", "query",
)


def extract_params(url: str) -> dict[str, list[str]]:
    """{param_name: [sample values]} for one URL — no values stored upstream."""
    query = urlparse(url).query
    if not query:
        return {}
    params: dict[str, list[str]] = {}
    for name, value in parse_qsl(query, keep_blank_values=True):
        params.setdefault(name.lower(), [])
        if value and value not in params[name.lower()]:
            params[name.lower()] = (params[name.lower()] + [value])[:3]
    return params


def analyze(urls: list[str]) -> dict:
    aggregate: dict[str, dict] = {}
    for url in urls:
        for name, values in extract_params(url).items():
            entry = aggregate.setdefault(name, {
                "parameter": name, "occurrences": 0, "sample_urls": [],
                "sample_values": [],
            })
            entry["occurrences"] += 1
            if url not in entry["sample_urls"] and len(entry["sample_urls"]) < 3:
                entry["sample_urls"].append(url)
            for value in values:
                if value not in entry["sample_values"] and len(entry["sample_values"]) < 3:
                    entry["sample_values"].append(value)
    rows = sorted(aggregate.values(), key=lambda e: -e["occurrences"])
    for row in rows:
        row["interesting"] = any(
            hint in row["parameter"] for hint in INTERESTING_RE)
    return {
        "urls_with_params": sum(1 for u in urls if urlparse(u).query),
        "param_count": len(rows),
        "interesting_count": sum(1 for r in rows if r["interesting"]),
        "parameters": rows,
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", help="page URL (query params included if any)")
    parser.add_argument("--depth", type=int, default=1,
                        help="also collect from same-scope linked pages")
    parser.add_argument("--max-pages", type=int, default=10)
    parser.add_argument("--delay", type=float, default=0.5)
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--allow-private", action="store_true")
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    seed = args.url if "://" in args.url else f"https://{args.url}"
    scope = ScopeManager([seed], allow_private=args.allow_private)
    rm = RequestManager(delay=args.delay, timeout=args.timeout, scope=scope)
    urls: list[str] = []
    try:
        visited: set[str] = set()
        queue = [normalize(seed, seed) or seed]
        while queue and len(visited) < max(1, args.max_pages):
            current = queue.pop(0)
            if current in visited:
                continue
            visited.add(current)
            urls.append(current)
            if args.depth <= 0:
                continue
            response = rm.get(current)
            if not response.ok or not is_html_content_type(response.content_type()):
                continue
            parsed = extract_page(response.text)
            for link in parsed["links"]:
                absolute = normalize(link.get("href") or "", current)
                if absolute and scope.allows(absolute)[0] and absolute not in visited:
                    queue.append(absolute)
    finally:
        rm.close()
    results = analyze(urls)
    results["seed"] = seed
    results["urls_fetched"] = len(urls)
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({k: results[k] for k in
                             ("seed", "urls_fetched", "urls_with_params",
                              "param_count", "interesting_count")}))
        if results["parameters"]:
            print()
            print(render_rows(results["parameters"][:40],
                              columns=["parameter", "interesting", "occurrences",
                                       "sample_values"]))
            if results["param_count"] > 40:
                note(f"... {results['param_count'] - 40} more — use --json")
        else:
            note("no query parameters found")
        if results["interesting_count"]:
            warn(f"{results['interesting_count']} parameter(s) flagged as "
                 f"interesting sinks — test only within your authorized scope")
    host = urlparse(seed).hostname or seed
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "params", host, results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "params",
        parents=[common_flags()],
        help="collect and flag query parameters across pages",
        description="URL parameter extractor — names, frequency, samples; "
                    "classic sink parameters flagged for authorized testing.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="params", parents=[common_flags()],
        description="URL parameter analyzer (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
