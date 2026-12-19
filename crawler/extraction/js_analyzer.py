#!/usr/bin/env python3
"""JavaScript analyzer — URLs, API routes and config references in JS.

Fetches the first-party scripts a page loads and mines each file for:
absolute URLs, API-style routes, sourceMappingURL references, bundler
fingerprints, and potential credential-looking config keys.

Potential secrets are flagged but REDACTED (first 4 chars only) — the goal
is a map of what is exposed so the owner can fix it, not a credential dump.
Flagged findings stay on your target and in your report; verify against
your own authorized copy of the code before treating anything as real.

Examples:
    gravyard crawler js https://in-scope.example
    gravyard crawler js https://in-scope.example --max-js 20 --json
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
from core.output import note, render_record, render_rows, success, warn

from crawler.core.html_extract import extract_page, is_html_content_type
from crawler.core.request_manager import RequestManager
from crawler.core.scope_manager import ScopeManager
from crawler.core.storage import ResultStore
from crawler.engine.url_manager import normalize

ABS_URL_RE = re.compile(r"""["'`](https?://[^\s"'`<>\\]{4,300})["'`]""")
ROUTE_RE = re.compile(
    r"""["'`](/(?:api|v\d|rest|graphql|ajax|service|rpc|internal|admin|private)/"""
    r"""[A-Za-z0-9._\-/]{1,120})["'`]""")
SOURCEMAP_RE = re.compile(r"//#\s*sourceMappingURL=(\S+)")
SECRET_RE = re.compile(
    r"""(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|secret|"""
    r"""client[_-]?secret|private[_-]?key|password|passwd|pwd|bearer)"""
    r"""["'`\s:=]{1,4}["'`]([A-Za-z0-9_\-.=+/]{8,128})["'`]""", re.IGNORECASE)
BUNDLER_HINTS = {
    "webpack": re.compile(r"webpackJsonp|__webpack_require__"),
    "vite": re.compile(r"__vite__|vite/"),
    "react": re.compile(r"__NEXT_DATA__|react(-dom)?\.production|_reactListener"),
    "vue": re.compile(r"__VUE__|vue\.runtime"),
    "angular": re.compile(r"ngversion|angular\.min\.js|NG_COMPILER|ng-app"),
    "sentry": re.compile(r"@sentry|Sentry\.init"),
}


def redact(value: str) -> str:
    return value[:4] + "…" if len(value) > 8 else "…"


def analyze_js(text: str) -> dict:
    """Mine one JS body — pure, unit-testable."""
    urls = list(dict.fromkeys(ABS_URL_RE.findall(text)))[:200]
    routes = list(dict.fromkeys(ROUTE_RE.findall(text)))[:200]
    secrets = [
        {"pattern_hint": match.group(0).split('"')[0].split("'")[0][:30],
         "value_preview": redact(match.group(1))}
        for match in SECRET_RE.finditer(text)
    ][:20]
    bundlers = [name for name, hint in BUNDLER_HINTS.items() if hint.search(text)]
    sourcemap = SOURCEMAP_RE.search(text)
    return {
        "size": len(text),
        "urls": urls,
        "routes": routes,
        "potential_secrets": secrets,
        "bundler_hints": bundlers,
        "source_map": sourcemap.group(1) if sourcemap else None,
    }


def collect(site_url: str, rm: RequestManager, scope: ScopeManager,
            max_js: int) -> dict:
    page = rm.get(site_url)
    if not page.ok or not is_html_content_type(page.content_type()):
        return {"error": page.error or page.status, "files": []}
    parsed = extract_page(page.text)
    files: list[dict] = []
    seen: set[str] = set()
    candidates: list[str] = []
    for src in parsed["scripts"]:
        absolute = normalize(src, page.url or site_url)
        if absolute and absolute not in seen and scope.allows(absolute)[0]:
            seen.add(absolute)
            candidates.append(absolute)
    for js_url in candidates[:max_js]:
        response = rm.get(js_url)
        entry = {"url": js_url, "status": response.status, "analysis": {}}
        if response.ok:
            entry["analysis"] = analyze_js(response.text)
        else:
            entry["error"] = response.error or response.status
        files.append(entry)
    # sites that ship everything inline: analyze the page body directly
    if len(files) == 0 and "<script" in page.text.lower():
        inline_analysis = analyze_js(page.text)
        if inline_analysis["urls"] or inline_analysis["routes"]:
            files.append({"url": "(inline scripts)", "status": page.status,
                          "analysis": inline_analysis})
    return {"page_url": page.url or site_url, "files": files}


def summarize(results: dict) -> dict:
    urls, routes, secrets, maps = set(), set(), 0, 0
    for entry in results.get("files", []):
        analysis = entry.get("analysis") or {}
        urls.update(analysis.get("urls") or [])
        routes.update(analysis.get("routes") or [])
        secrets += len(analysis.get("potential_secrets") or [])
        maps += 1 if analysis.get("source_map") else 0
    return {
        "files_analyzed": len(results.get("files", [])),
        "unique_urls": len(urls),
        "unique_routes": len(routes),
        "potential_secrets_flagged": secrets,
        "source_maps": maps,
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", help="page URL whose scripts to analyze")
    parser.add_argument("--max-js", type=int, default=10)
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
    totals = summarize(results)
    if args.json:
        results["summary"] = totals
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record(totals))
        rows = []
        for entry in results.get("files", []):
            analysis = entry.get("analysis") or {}
            for route in analysis.get("routes", [])[:15]:
                rows.append({"url": entry["url"], "route": route})
            if analysis.get("potential_secrets"):
                rows.append({"url": entry["url"],
                             "route": f"⚠ {len(analysis['potential_secrets'])} "
                                      f"potential secret reference(s) — see JSON"})
            if analysis.get("source_map"):
                rows.append({"url": entry["url"],
                             "route": f"source map: {analysis['source_map']}"})
        if rows:
            print()
            print(render_rows(rows[:60]))
        if totals["potential_secrets_flagged"]:
            warn("potential credential references found (values redacted) — "
                 "report to the site owner within your authorized engagement")
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "js", urlparse(seed).hostname or seed, {**results, "summary": totals})
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "js",
        parents=[common_flags()],
        help="analyze first-party JS: URLs, routes, config refs (redacted)",
        description="JavaScript analyzer — endpoints, bundler fingerprints, "
                    "source maps and redacted secret-flags from page scripts.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="js", parents=[common_flags()],
        description="JavaScript analyzer (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
