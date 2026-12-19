#!/usr/bin/env python3
"""RSS & news intelligence — collect public updates from RSS/Atom feeds.

Autodetects feed links on a page (<link rel=alternate>) or accepts a feed
URL directly, then parses RSS 2.0 and Atom items (stdlib ElementTree).

Passive: public feed fetches.

Examples:
    gravyard crawler rss https://in-scope.example
    gravyard crawler rss https://in-scope.example/feed --limit 30 --json
"""
from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success

from crawler.core.html_extract import extract_page
from crawler.core.request_manager import RequestManager
from crawler.core.storage import ResultStore

FEED_TYPES = ("application/rss+xml", "application/atom+xml", "application/feed+json")


def autodiscover(page_html: str) -> list[str]:
    """Feed URLs declared in a page's <link rel=alternate> tags."""
    parsed = extract_page(page_html)
    # the generic extractor keeps metas but not link rels — do it inline
    import re
    links = re.findall(
        r"<link\b[^>]*rel=[\"'][^\"']*alternate[^\"']*[\"'][^>]*>", page_html,
        re.IGNORECASE)
    feeds = []
    for tag in links:
        if not any(t in tag.lower() for t in FEED_TYPES):
            continue
        match = re.search(r'href=[\"\']([^\"\']+)', tag, re.IGNORECASE)
        if match:
            feeds.append(match.group(1))
    return feeds


def parse_feed(xml_text: str) -> dict:
    """Parse RSS2/Atom into {title, items:[...]} — pure, unit-testable."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValueError(f"invalid feed XML: {exc}") from exc

    def local(tag: str) -> str:
        return tag.split("}")[-1]

    if local(root.tag) == "rss":
        channel = next((c for c in root if local(c.tag) == "channel"), root)
        title = ""
        items = []
        for child in channel:
            if local(child.tag) == "title" and child.text:
                title = child.text.strip()
            if local(child.tag) != "item":
                continue
            entry = {}
            for field in child:
                name = local(field.tag)
                if name in ("title", "link", "pubDate", "description", "guid"):
                    entry[name] = (field.text or "").strip()[:500]
            items.append(entry)
        return {"format": "rss", "title": title, "items": items}
    if local(root.tag) == "feed":
        title = ""
        items = []
        for child in root:
            if local(child.tag) == "title" and child.text:
                title = child.text.strip()
            if local(child.tag) != "entry":
                continue
            entry = {}
            for field in child:
                name = local(field.tag)
                if name == "link":
                    href = field.get("href")
                    if href and "link" not in entry:
                        entry["link"] = href
                elif name in ("title", "updated", "published", "summary"):
                    entry[name] = (field.text or "").strip()[:500]
            items.append(entry)
        return {"format": "atom", "title": title, "items": items}
    raise ValueError(f"not an RSS/Atom feed (root: {local(root.tag)})")


def collect(feed_url: str, limit: int, timeout: float = 20.0) -> dict:
    rm = RequestManager(timeout=timeout, max_retries=0)
    try:
        response = rm.get(feed_url)
    finally:
        rm.close()
    if not response.ok:
        raise ValueError(f"feed fetch failed: {response.error or response.status}")
    feed = parse_feed(response.text)
    feed["url"] = feed_url
    feed["item_count"] = len(feed["items"])
    feed["items"] = feed["items"][:limit]
    return feed


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", help="feed URL, or a page URL to autodiscover")
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    feed_url = args.url if "://" in args.url else f"https://{args.url}"
    rm = RequestManager(timeout=args.timeout, max_retries=0)
    try:
        response = rm.get(feed_url)
    finally:
        rm.close()
    if not response.ok:
        fail(f"fetch failed: {response.error or response.status}")
    if "<html" in response.text[:500].lower():
        feeds = autodiscover(response.text)
        if not feeds:
            fail(f"no RSS/Atom feed declared on {feed_url} — pass a feed URL")
        note(f"autodiscovered {len(feeds)} feed(s), using the first")
        feed_url = feeds[0]
        if "://" not in feed_url:
            from urllib.parse import urljoin
            feed_url = urljoin(feed_url, feed_url)
    try:
        results = collect(feed_url, args.limit, args.timeout)
    except ValueError as exc:
        fail(str(exc))
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({"feed": results.get("url"),
                             "title": results.get("title"),
                             "format": results.get("format"),
                             "items": results.get("item_count")}))
        if results.get("items"):
            print()
            print(render_rows(results["items"]))
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "rss", urlparse(feed_url).hostname or feed_url, results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "rss",
        parents=[common_flags()],
        help="collect public updates from RSS/Atom feeds",
        description="RSS & news intelligence — autodiscover feeds on a page, "
                    "parse RSS 2.0 / Atom items.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="rss", parents=[common_flags()],
        description="RSS & news intelligence (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
