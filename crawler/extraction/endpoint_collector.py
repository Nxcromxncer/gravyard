#!/usr/bin/env python3
"""Endpoint collector — discover API endpoints referenced in HTML and JS.

Pulls page HTML plus the first-party JavaScript it loads, then extracts
candidate endpoints: /api/, /v1/, graphql, wp-json, fetch()/axios calls,
.json/.php resources. A map of where the frontend talks to the backend.

Passive: only fetches the page and scripts it already references.

Examples:
    gravyard crawler endpoints https://in-scope.example
    gravyard crawler endpoints https://in-scope.example --max-js 30 --json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urljoin, urlparse

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import note, render_record, render_rows, success

from crawler.core.html_extract import extract_page, is_html_content_type
from crawler.core.request_manager import RequestManager
from crawler.core.scope_manager import ScopeManager
from crawler.core.storage import ResultStore
from crawler.engine.url_manager import normalize

PATH_RE = re.compile(r"""["'`](/(?:[A-Za-z0-9._\-/]{2,120}))["'`]""")
ABS_URL_RE = re.compile(r"""["'`](https?://[^\s"'`<>]{4,200})["'`]"""
)
FETCH_CALL_RE = re.compile(
    r"""(?:fetch|axios(?:\.\w+)?|\.open)\s*\(\s*["'`]([^"'`\s]{2,200})["'`]""",
    re.IGNORECASE,
)
API_HINT_RE = re.compile(
    r"(?:/api|/v\d+|/rest|/graphql|/gql|/ajax|/service|/rpc|wp-json|_next/data|"
    r"/backend|/gateway)", re.IGNORECASE)
DOC_EXTS = (".json", ".php", ".do", ".action", ".aspx", ".asmx", ".jsp", ".cgi")
SKIP_EXTS = (".css", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
             ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".map")


def classify(value: str) -> str:
    path = urlparse(value).path.lower() if "://" in value else value.lower()
    if "graphql" in path:
        return "graphql"
    if API_HINT_RE.search(path):
        return "api"
    if path.endswith(DOC_EXTS):
        return "document"
    if path.endswith(SKIP_EXTS):
        return "asset"
    if path.startswith("/"):
        return "route"
    return "url"


def extract_endpoints(text: str, base_url: str) -> list[str]:
    """Candidate endpoints from one HTML/JS body (raw, un-deduped)."""
    candidates: list[str] = []
    for match in FETCH_CALL_RE.finditer(text):
        candidates.append(match.group(1))
    for match in PATH_RE.finditer(text):
        path = match.group(1)
        if len(path) > 2 and not path.endswith(SKIP_EXTS):
            candidates.append(path)
    for match in ABS_URL_RE.finditer(text):
        candidates.append(match.group(1))
    resolved = []
    for value in candidates:
        absolute = urljoin(base_url, value)
        if classify(absolute) == "asset":
            continue
        resolved.append(absolute)
    return resolved


def collect(site_url: str, rm: RequestManager, scope: ScopeManager,
            max_js: int) -> dict:
    page = rm.get(site_url)
    if not page.ok or not is_html_content_type(page.content_type()):
        return {"pages": [], "js_files": [], "error": page.error or page.status}
    parsed = extract_page(page.text)
    js_urls = []
    for src in parsed["scripts"]:
        absolute = normalize(src, page.url or site_url)
        if absolute and scope.allows(absolute)[0]:
            js_urls.append(absolute)
    js_urls = js_urls[:max_js]
    js_bodies: list[tuple[str, str]] = []
    for js_url in js_urls:
        response = rm.get(js_url)
        if response.ok:
            js_bodies.append((js_url, response.text))

    endpoints: dict[str, dict] = {}
    sources = [("page", page.url or site_url, page.text)] + \
              [("js", url, body) for url, body in js_bodies]
    for kind, source_url, body in sources:
        for value in extract_endpoints(body, source_url):
            entry = endpoints.setdefault(value, {
                "endpoint": value, "kind": classify(value), "sources": [],
                "count": 0,
            })
            entry["count"] += 1
            label = f"{kind}:{source_url}"
            if label not in entry["sources"] and len(entry["sources"]) < 4:
                entry["sources"].append(label)
    return {
        "page_url": page.url or site_url,
        "js_files_analyzed": [url for url, _ in js_bodies],
        "endpoints": sorted(endpoints.values(),
                            key=lambda e: (-e["count"], e["endpoint"])),
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", help="page URL to analyze")
    parser.add_argument("--max-js", type=int, default=15,
                        help="max first-party JS files to fetch (default 15)")
    parser.add_argument("--delay", type=float, default=0.5)
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--allow-private", action="store_true")
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    seed = args.url if "://" in args.url else f"https://{args.url}"
    scope = ScopeManager([seed], allow_private=args.allow_private)
    rm = RequestManager(delay=args.delay, timeout=args.timeout, scope=scope)
    try:
        results = collect(seed, rm, scope, args.max_js)
    finally:
        rm.close()
    if results.get("error"):
        note(f"page fetch failed: {results['error']}")
    counts: dict[str, int] = {}
    for entry in results.get("endpoints", []):
        counts[entry["kind"]] = counts.get(entry["kind"], 0) + 1
    results["counts"] = counts
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        rows = [{"kind": e["kind"], "endpoint": e["endpoint"], "hits": e["count"]}
                for e in results.get("endpoints", [])]
        print(render_record({"page": results.get("page_url"),
                             "js_files": len(results.get("js_files_analyzed", [])),
                             **counts}))
        if rows:
            print()
            print(render_rows(rows[:100]))
            if len(rows) > 100:
                note(f"... {len(rows) - 100} more endpoints — use --json")
        else:
            note("no endpoints found")
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "endpoints", urlparse(seed).hostname or seed, results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "endpoints",
        parents=[common_flags()],
        help="discover API endpoints referenced in HTML and JavaScript",
        description="Endpoint collector — /api/, graphql, fetch()/axios targets "
                    "mined from the page and its first-party JS.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="endpoints", parents=[common_flags()],
        description="Endpoint collector (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
