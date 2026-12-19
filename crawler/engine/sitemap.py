#!/usr/bin/env python3
"""Sitemap analyzer: parse sitemap.xml (and indexes) into a URL inventory.

Sitemaps are the site's own list of URLs — usually the highest-value crawl
map you can get. This tool fetches /sitemap.xml (or a robots.txt-declared
or --sitemap URL), parses <urlset> and <sitemapindex> entries recursively,
and reports lastmod dates, priorities and per-extension counts.

Passive: one-few GETs.

Examples:
    gravyard crawler sitemap https://in-scope.example
    gravyard crawler sitemap https://in-scope.example --sitemap https://in-scope.example/news.xml
"""
from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success, warn

from crawler.core.request_manager import RequestManager
from crawler.core.storage import ResultStore

NS = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
MAX_INDEX_DEPTH = 3


def parse_sitemap_xml(text: str) -> tuple[list[dict], list[str]]:
    """Parse one sitemap document → (url entries, child sitemap URLs).

    Pure and namespace-tolerant (works with or without the sitemap xmlns).
    """
    entries, children = [], []
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError(f"invalid sitemap XML: {exc}") from exc
    local = root.tag.split("}")[-1]
    for child in root:
        tag = child.tag.split("}")[-1]
        if local == "sitemapindex" or tag == "sitemap":
            loc = child.find(f"{NS}loc")
            if loc is None:
                loc = child.find("loc")
            if loc is not None and (loc.text or "").strip():
                children.append(loc.text.strip())
            continue
        if tag != "url":
            continue
        entry = {}
        for field in child:
            name = field.tag.split("}")[-1]
            if field.text and field.text.strip():
                entry[name] = field.text.strip()
        if entry.get("loc"):
            entries.append(entry)
    return entries, children


def analyze_sitemap(sitemap_url: str, rm: RequestManager) -> dict:
    all_entries, visited, errors = [], [], []
    queue = [sitemap_url]
    indexes = 0
    while queue and len(visited) < 10:
        current = queue.pop(0)
        visited.append(current)
        response = rm.get(current)
        if not response.ok:
            errors.append({"url": current, "error": response.error or response.status})
            continue
        try:
            entries, children = parse_sitemap_xml(response.text)
        except ValueError as exc:
            errors.append({"url": current, "error": str(exc)})
            continue
        if children:
            indexes += 1
            queue.extend(children[:20])
        for entry in entries:
            if entry["loc"] not in [e["loc"] for e in all_entries]:
                all_entries.append(entry)

    extensions = Counter(
        urlparse(e["loc"]).path.rsplit(".", 1)[-1].lower()
        for e in all_entries if "." in urlparse(e["loc"]).path
    )
    lastmods = sorted({e["lastmod"] for e in all_entries if e.get("lastmod")}, reverse=True)
    return {
        "sitemap_url": sitemap_url,
        "documents_parsed": len(visited),
        "sitemap_indexes": indexes,
        "url_count": len(all_entries),
        "extensions": dict(extensions),
        "latest_lastmod": lastmods[0] if lastmods else None,
        "urls": [{"url": e["loc"], "lastmod": e.get("lastmod", ""),
                  "priority": e.get("priority", ""),
                  "changefreq": e.get("changefreq", "")} for e in all_entries],
        "errors": errors,
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", help="site base URL")
    parser.add_argument("--sitemap", help="explicit sitemap URL (default /sitemap.xml)")
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--delay", type=float, default=0.5)
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    base = args.url if "://" in args.url else f"https://{args.url}"
    sitemap_url = args.sitemap or base.rstrip("/") + "/sitemap.xml"
    rm = RequestManager(timeout=args.timeout, delay=args.delay)
    try:
        results = analyze_sitemap(sitemap_url, rm)
    finally:
        rm.close()
    if results["url_count"] == 0 and results["errors"]:
        fail(f"no sitemap at {sitemap_url}: {results['errors'][0]['error']}")
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        summary = {k: results[k] for k in (
            "sitemap_url", "documents_parsed", "sitemap_indexes",
            "url_count", "extensions", "latest_lastmod")}
        print(render_record(summary))
        if results["urls"]:
            print()
            print(render_rows(results["urls"][:50]))
            if results["url_count"] > 50:
                note(f"... {results['url_count'] - 50} more URLs in the JSON output")
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "sitemap", urlparse(base).hostname or base, results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "sitemap",
        parents=[common_flags()],
        help="parse XML sitemaps (and indexes) into a URL inventory",
        description="Sitemap analyzer — the site's own URL list: lastmod dates, "
                    "priorities, per-extension counts.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sitemap", parents=[common_flags()],
        description="Sitemap analyzer (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
