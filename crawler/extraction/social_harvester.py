#!/usr/bin/env python3
"""Social handle harvester — publicly linked social media profiles.

Scans page links for the platform profiles the site itself advertises
(github, x/twitter, linkedin, instagram, facebook, youtube, tiktok,
telegram, reddit, bluesky, ...). No login-walled scraping: if a platform
hides profiles behind auth, that is a job for --official API keys, not this.

Examples:
    gravyard crawler social https://in-scope.example
    gravyard crawler social https://in-scope.example --depth 2 --max-pages 30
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
from core.output import note, render_rows, success

from crawler.core.storage import ResultStore
from crawler.engine.crawler import collect_crawl

# platform -> compiled regex over link hrefs; group(1) is the handle
PLATFORM_PATTERNS: dict[str, re.Pattern] = {
    "github": re.compile(r"github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)(?:[/?#]|$)"),
    "x": re.compile(r"(?:twitter|x)\.com/@?([A-Za-z0-9_]{1,15})(?:[/?#]|$)"),
    "linkedin": re.compile(r"linkedin\.com/(?:in|company)/([A-Za-z0-9_\-%.]{2,100})"),
    "instagram": re.compile(r"instagram\.com/([A-Za-z0-9_.]{1,30})(?:[/?#]|$)"),
    "facebook": re.compile(r"facebook\.com/(?:profile\.php\?id=(\d+)|([A-Za-z0-9.]{5,50}))(?:[/?#]|$)"),
    "tiktok": re.compile(r"tiktok\.com/@([A-Za-z0-9_.]{1,30})"),
    "youtube": re.compile(r"youtube\.com/(@[A-Za-z0-9_.-]{1,40}|channel/[\w-]+|c/[A-Za-z0-9_.-]+|user/[A-Za-z0-9_.-]+)"),
    "telegram": re.compile(r"(?:t\.me|telegram\.me)/([A-Za-z0-9_]{4,32})(?:[/?#]|$)"),
    "reddit": re.compile(r"reddit\.com/(?:u|user|r)/([A-Za-z0-9_-]{2,40})"),
    "pinterest": re.compile(r"pinterest\.[a-z.]+/([A-Za-z0-9_]{2,40})(?:[/?#]|$)"),
    "medium": re.compile(r"medium\.com/@([A-Za-z0-9_.-]{1,40})"),
    "gitlab": re.compile(r"gitlab\.com/([A-Za-z0-9_.-]{1,64})(?:[/?#]|$)"),
    "discord": re.compile(r"discord\.gg/([A-Za-z0-9]+)"),
    "keybase": re.compile(r"keybase\.io/([A-Za-z0-9_]{1,32})"),
    "dribbble": re.compile(r"dribbble\.com/([A-Za-z0-9_-]{1,30})(?:[/?#]|$)"),
    "bluesky": re.compile(r"bsky\.app/profile/([A-Za-z0-9.\-:]+)"),
    "mastodon": re.compile(r"mastodon\.[a-z.]+/(@[A-Za-z0-9_.]+)"),
}

# site chrome paths that are not profiles
RESERVED_PATHS = {
    "about", "features", "pricing", "security", "privacy", "terms", "blog",
    "jobs", "careers", "marketplace", "topics", "trending", "collections",
    "sitemap", "login", "signup", "join", "explore", "settings", "home",
    "site", "official", "business", "legal", "developers", "docs", "help",
}


def handle_from_url(platform: str, url: str) -> str | None:
    match = PLATFORM_PATTERNS[platform].search(url)
    if not match:
        return None
    handle = next(g for g in match.groups() if g)
    if platform in ("github", "gitlab", "pinterest", "dribbble") and \
            handle.lower() in RESERVED_PATHS:
        return None
    return handle


def extract_social(parsed: dict, page_url: str) -> list[dict]:
    """Social profile references from one parsed page (link-based)."""
    handles: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for link in parsed.get("links") or []:
        href = link.get("href") or ""
        if "://" not in href:
            continue
        for platform, pattern in PLATFORM_PATTERNS.items():
            if pattern.search(href):
                handle = handle_from_url(platform, href)
                if not handle:
                    continue
                key = (platform, handle.lower())
                if key in seen:
                    continue
                seen.add(key)
                handles.append({
                    "platform": platform,
                    "handle": handle,
                    "url": href.split("?")[0],
                    "source": page_url,
                })
    return handles


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", help="site URL to harvest from")
    parser.add_argument("--depth", type=int, default=1)
    parser.add_argument("--max-pages", type=int, default=10)
    parser.add_argument("--delay", type=float, default=0.5)
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--allow-private", action="store_true")
    parser.add_argument("--no-robots", action="store_true")
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    crawl = collect_crawl(
        args.url, mode="bfs", max_depth=max(0, args.depth),
        max_pages=max(1, args.max_pages), delay=args.delay,
        timeout=args.timeout, respect_robots=not args.no_robots,
        allow_private=args.allow_private,
    )
    handles = crawl["social_handles"]
    domain = urlparse(crawl["seed"]).hostname or crawl["seed"]
    results = {
        "target": domain,
        "pages_fetched": crawl["stats"]["requested"],
        "count": len(handles),
        "handles": handles,
    }
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        if handles:
            print(render_rows(handles, columns=["platform", "handle", "url", "source"]))
        else:
            note("no social profile links found in the crawled pages")
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "social", domain, results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "social",
        parents=[common_flags()],
        help="extract publicly linked social media handles/profiles",
        description="Social handle harvester — the profiles a site links to "
                    "itself (17 platforms recognised).",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="social", parents=[common_flags()],
        description="Social handle harvester (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
