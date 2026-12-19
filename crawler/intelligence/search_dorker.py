#!/usr/bin/env python3
"""Search dork automation — asset discovery through search engines.

Runs a query (dorks included) against pluggable engines:

- duckduckgo (default) — keyless HTML endpoint, politely rate-limited;
  check DDG's terms before heavy use
- google-cse — Google Programmable Search JSON API (GOOGLE_API_KEY +
  GOOGLE_CSE_ID, or flags)
- bing — Azure Bing Search v7 (BING_API_KEY, or flag)

Passive: public search results only.

Examples:
    gravyard crawler dork "site:in-scope.example ext:pdf"
    gravyard crawler dork "inurl:admin site:in-scope.example" --limit 30 --json
    gravyard crawler dork "site:in-scope.example" --engine google-cse
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from html import unescape
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlparse

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.config import get_setting
from core.output import fail, note, render_record, render_rows, success, warn

from crawler.core.request_manager import RequestManager
from crawler.core.storage import ResultStore

DDG_URL = "https://html.duckduckgo.com/html/?q={q}"
DDG_ANCHOR_RE = re.compile(r'<a\b([^>]*\bresult__a\b[^>]*)>(.*?)</a>',
                           re.IGNORECASE | re.DOTALL)
HREF_RE = re.compile(r'href="([^"]+)"', re.IGNORECASE)
DDG_SNIPPET_RE = re.compile(
    r'class="[^"]*result__snippet[^"]*"[^>]*>(.*?)</a>', re.IGNORECASE | re.DOTALL)
TAG_RE = re.compile(r"<[^>]+>")


def _clean_html(text: str) -> str:
    return re.sub(r"\s+", " ", unescape(unquote(TAG_RE.sub("", text)))).strip()


def _unwrap_ddg(href: str) -> str:
    if "//duckduckgo.com/l/?" in href or "/l/?uddg=" in href:
        parsed = urlparse(href if "://" in href else f"https:{href}")
        return parse_qs(parsed.query).get("uddg", [href])[0]
    return href


def search_duckduckgo(query: str, rm: RequestManager, limit: int) -> list[dict]:
    response = rm.get(DDG_URL.format(q=quote(query, safe="")))
    if response.status == 202 or (not response.ok and "challenge" in response.text.lower()):
        raise RuntimeError(
            "duckduckgo returned a bot challenge (HTTP 202) — the keyless HTML "
            "endpoint rejects some networks. Use --engine google-cse or --engine "
            "bing with their official API keys, or retry later from another network.")
    if not response.ok:
        raise RuntimeError(f"duckduckgo failed: {response.error or response.status}")
    html = response.text
    results: list[dict] = []
    seen: set[str] = set()
    snippets = DDG_SNIPPET_RE.findall(html)
    for index, match in enumerate(DDG_ANCHOR_RE.finditer(html)):
        href_match = HREF_RE.search(match.group(1))
        if not href_match:
            continue
        url = _unwrap_ddg(href_match.group(1))
        if url.startswith("//"):
            url = "https:" + url
        if url in seen:
            continue
        seen.add(url)
        results.append({
            "title": _clean_html(match.group(2)),
            "url": url,
            "snippet": _clean_html(snippets[index]) if index < len(snippets) else "",
        })
        if len(results) >= limit:
            break
    return results


def search_google_cse(query: str, rm: RequestManager, limit: int,
                      api_key: str, cx: str) -> list[dict]:
    url = ("https://www.googleapis.com/customsearch/v1"
           f"?key={api_key}&cx={cx}&num={min(limit, 10)}&q={quote(query, safe='')}")
    response = rm.get(url)
    if not response.ok:
        raise RuntimeError(f"google-cse failed: {response.error or response.status}")
    data = response.json()
    return [{
        "title": item.get("title", ""),
        "url": item.get("link", ""),
        "snippet": item.get("snippet", ""),
    } for item in data.get("items", [])][:limit]


def search_bing(query: str, rm: RequestManager, limit: int, api_key: str) -> list[dict]:
    import requests  # bing needs a custom header; use requests directly
    response = requests.get(
        "https://api.bing.microsoft.com/v7.0/search",
        params={"q": query, "count": min(limit, 50), "responseFilter": "Webpages"},
        headers={"Ocp-Apim-Subscription-Key": api_key,
                 "User-Agent": "gravyard-crawler"}, timeout=30)
    if not response.ok:
        raise RuntimeError(f"bing failed: {response.status_code} {response.text[:150]}")
    pages = (response.json().get("webPages") or {}).get("value") or []
    return [{
        "title": p.get("name", ""), "url": p.get("url", ""),
        "snippet": p.get("snippet", ""),
    } for p in pages][:limit]


def search(query: str, engine: str, rm: RequestManager, limit: int,
           *, google_key: str = "", cx: str = "", bing_key: str = "") -> dict:
    if engine == "duckduckgo":
        results = search_duckduckgo(query, rm, limit)
    elif engine == "google-cse":
        if not google_key or not cx:
            raise RuntimeError("google-cse needs GOOGLE_API_KEY and GOOGLE_CSE_ID "
                               "(or --api-key/--cx)")
        results = search_google_cse(query, rm, limit, google_key, cx)
    elif engine == "bing":
        if not bing_key:
            raise RuntimeError("bing needs BING_API_KEY (or --api-key)")
        results = search_bing(query, rm, limit, bing_key)
    else:
        raise RuntimeError(f"unknown engine: {engine}")
    return {"query": query, "engine": engine, "count": len(results),
            "results": results}


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("query", help="search query / dork")
    parser.add_argument("--engine", default="duckduckgo",
                        choices=["duckduckgo", "google-cse", "bing"])
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--delay", type=float, default=2.0,
                        help="be polite to the search endpoint (default 2s)")
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--api-key", help="google/bing API key depending on engine")
    parser.add_argument("--cx", help="Google Programmable Search engine id")
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    google_key = args.api_key or os.environ.get("GOOGLE_API_KEY") or ""
    cx = args.cx or os.environ.get("GOOGLE_CSE_ID") or \
        str(get_setting("crawler", "google_cse_id") or "")
    bing_key = args.api_key or os.environ.get("BING_API_KEY") or ""
    rm = RequestManager(timeout=args.timeout, max_retries=0, delay=args.delay)
    try:
        results = search(args.query, args.engine, rm, args.limit,
                         google_key=google_key, cx=cx, bing_key=bing_key)
    except RuntimeError as exc:
        fail(str(exc))
    finally:
        rm.close()
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({"query": results["query"],
                             "engine": results["engine"],
                             "count": results["count"]}))
        if results["results"]:
            print()
            print(render_rows(results["results"][:40]))
            if results["count"] > 40:
                note(f"... {results['count'] - 40} more — use --json")
        else:
            note("no results (dorks may be filtered by the engine)")
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "dork", args.query[:80], results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "dork",
        parents=[common_flags()],
        help="run search-engine dorks (duckduckgo / google-cse / bing)",
        description="Google/Bing/DuckDuckGo dork automation — search-engine "
                    "asset discovery via keyless or official-API engines.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dork", parents=[common_flags()],
        description="Search dork automation (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
