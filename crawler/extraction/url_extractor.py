#!/usr/bin/env python3
"""URL extractor — pull and categorize every URL referenced by a page.

Collects anchors, assets, iframes and bare http(s) links in body text, then
tags each one: internal vs external, page / document / asset / social /
mailto / feed. The document bucket (pdf, docx, xlsx, ...) is what feeds
downstream collection.

Examples:
    gravyard crawler urls https://in-scope.example
    gravyard crawler urls https://in-scope.example --depth 2 --json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import note, render_record, render_rows, success

from crawler.core.html_extract import extract_page, resolve_urls
from crawler.core.request_manager import RequestManager
from crawler.core.scope_manager import ScopeManager
from crawler.core.storage import ResultStore
from crawler.engine.url_manager import normalize

TEXT_URL_RE = re.compile(r"https?://[^\s<>\"'`\)\]]+")

DOC_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv", "odt",
            "ods", "odp", "rtf", "zip", "tar", "gz", "tgz", "rar", "7z"}
ASSET_EXTS = {"css", "js", "mjs", "map", "png", "jpg", "jpeg", "gif", "webp",
              "svg", "ico", "avif", "woff", "woff2", "ttf", "eot", "otf",
              "mp3", "mp4", "webm", "ogg", "wav", "mov"}
FEED_HINTS = ("rss", "feed", "atom", ".xml")


def categorize(url: str, registrable: str) -> dict:
    """Tag one absolute URL: {category, type} — pure, unit-testable."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    ext = parsed.path.rsplit(".", 1)[-1].lower() if "." in parsed.path else ""
    internal = host == registrable or host.endswith(f".{registrable}")
    if parsed.scheme == "mailto":
        url_type = "mailto"
    elif parsed.scheme == "tel":
        url_type = "tel"
    elif ext in DOC_EXTS:
        url_type = "document"
    elif ext in ASSET_EXTS:
        url_type = "asset"
    elif any(hint in parsed.path.lower() for hint in FEED_HINTS) and ext == "xml":
        url_type = "feed"
    elif ext:
        url_type = "other"
    else:
        url_type = "page"
    return {"url": url, "category": "internal" if internal else "external",
            "type": url_type}


def extract_urls(parsed: dict, page_url: str, registrable: str) -> list[dict]:
    """All unique, categorized URLs referenced by one parsed page."""
    raw = []
    for link in parsed.get("links") or []:
        raw.append(link.get("href") or "")
    for bucket in ("scripts", "stylesheets", "images", "iframes"):
        raw.extend(parsed.get(bucket) or [])
    raw.extend(TEXT_URL_RE.findall(parsed.get("text") or ""))
    rows, seen = [], set()
    for value in raw:
        for absolute in resolve_urls([value], page_url) or ([value]
                if value.startswith("mailto:") or value.startswith("tel:") else []):
            if absolute in seen:
                continue
            seen.add(absolute)
            row = categorize(absolute, registrable)
            row["source"] = page_url
            rows.append(row)
    return rows


def summarize(rows: list[dict]) -> dict:
    counts: dict[str, int] = {}
    for row in rows:
        counts[f"{row['category']}_{row['type']}"] = \
            counts.get(f"{row['category']}_{row['type']}", 0) + 1
    return {
        "total_unique": len(rows),
        "by_type": dict(sorted(counts.items())),
        "documents": [r["url"] for r in rows if r["type"] == "document"],
        "feeds": [r["url"] for r in rows if r["type"] == "feed"],
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", help="page URL to extract from")
    parser.add_argument("--depth", type=int, default=0,
                        help="also fetch same-scope linked pages (default 0)")
    parser.add_argument("--max-pages", type=int, default=8)
    parser.add_argument("--delay", type=float, default=0.5)
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--allow-private", action="store_true")
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    seed = args.url if "://" in args.url else f"https://{args.url}"
    scope = ScopeManager([seed], allow_private=args.allow_private)
    registrable = next(iter(scope.domains), "")
    rm = RequestManager(delay=args.delay, timeout=args.timeout, scope=scope)
    try:
        all_rows: list[dict] = []
        visited: set[str] = set()
        queue = [seed]
        while queue and len(visited) < max(1, args.max_pages):
            current = normalize(queue.pop(0), seed) or ""
            if not current or current in visited:
                continue
            visited.add(current)
            response = rm.get(current)
            if not response.ok:
                continue
            parsed = extract_page(response.text)
            rows = extract_urls(parsed, current, registrable)
            all_rows.extend(rows)
            if args.depth > 0:
                for row in rows:
                    if row["category"] == "internal" and row["type"] == "page":
                        queue.append(row["url"])
    finally:
        rm.close()
    # dedupe across pages: same URL from several pages keeps first source
    unique: dict[str, dict] = {}
    for row in all_rows:
        unique.setdefault(row["url"], row)
    rows = list(unique.values())
    results = {
        "seed": seed,
        "pages_fetched": len(visited),
        **summarize(rows),
        "urls": rows,
    }
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({k: v for k, v in results.items()
                             if k not in ("urls",)}))
        if rows:
            print()
            print(render_rows(rows[:80], columns=["category", "type", "url"]))
            if len(rows) > 80:
                note(f"... {len(rows) - 80} more URLs — use --json for everything")
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "urls", registrable or seed, results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "urls",
        parents=[common_flags()],
        help="extract and categorize every URL a page references",
        description="URL extractor — links, assets, text URLs; tagged "
                    "internal/external and page/document/asset/social.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="urls", parents=[common_flags()],
        description="URL extractor (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
