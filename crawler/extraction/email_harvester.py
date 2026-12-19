#!/usr/bin/env python3
"""Email harvester — extract publicly listed email addresses from a site.

Collects mailto: links and plain-text addresses (including lightly
obfuscated "name [at] host [dot] tld" forms) from the seed page and, with
--depth, pages it links to. Only addresses the site itself publishes.

Deliberately filters the usual false positives (icon filenames like
img@2x.png, template/example addresses) — pass --all to keep everything.

Examples:
    gravyard crawler emails https://in-scope.example
    gravyard crawler emails https://in-scope.example --depth 2 --max-pages 30
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlparse

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_rows, success, warn

from crawler.core.storage import ResultStore
from crawler.engine.crawler import collect_crawl

EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+\-']+@[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)+"
)
# file names like icon@2x.png that pattern-match but are not addresses
NON_EMAIL_TAILS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
                   ".css", ".js", ".mp4", ".mov", ".woff", ".woff2", ".ttf")
NOISE_DOMAINS = {
    "example.com", "example.org", "example.net", "domain.com", "yourdomain.com",
    "yoursite.com", "website.com", "email.com", "test.com", "sentry.io",
    "sentry-next.wixpress.com", "wixpress.com", "domain.example",
}


def deobfuscate(text: str) -> str:
    """Join the common hand-obfuscated address forms before matching."""
    text = re.sub(r"\s*(?:\[\s*at\s*\]|\(\s*at\s*\)|\{\s*at\s*\}|%40)\s*", "@",
                  text, flags=re.IGNORECASE)
    text = re.sub(r"\s*(?:\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\})\s*", ".",
                  text, flags=re.IGNORECASE)
    return unquote(text)


def find_emails(text: str, *, include_noise: bool = False) -> list[str]:
    """Extract unique, plausible email addresses from any text."""
    found: list[str] = []
    for raw in EMAIL_RE.findall(deobfuscate(text or "")):
        email = raw.strip(".'").lower()
        if email.endswith(NON_EMAIL_TAILS):
            continue
        domain = email.rsplit("@", 1)[-1]
        if not include_noise and (domain in NOISE_DOMAINS or domain.endswith(".local")):
            continue
        if len(domain.split(".")) < 2:
            continue
        if email not in found:
            found.append(email)
    return found


def normalize_mailtos(mailtos: list[str]) -> list[str]:
    """mailto:alice@host.tld?subject=x -> alice@host.tld"""
    out = []
    for value in mailtos or []:
        address = value.split(":", 1)[-1].split("?", 1)[0]
        if address:
            out.append(address)
    return out


def extract_emails_from_page(parsed: dict, page_url: str) -> list[str]:
    """Emails from one parsed page (mailto links first, then body text)."""
    emails = normalize_mailtos(parsed.get("mailtos") or [])
    emails += find_emails(parsed.get("text") or "")
    # de-duplicate preserving order
    return list(dict.fromkeys(emails))


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", help="site URL to harvest from")
    parser.add_argument("--depth", type=int, default=1,
                        help="link depth (default 1 — seed page plus its links)")
    parser.add_argument("--max-pages", type=int, default=10)
    parser.add_argument("--all", action="store_true",
                        help="keep template/example addresses too")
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
    emails = crawl["emails"]
    if not args.all:
        emails = [e for e in emails
                  if e["email"].rsplit("@", 1)[-1] not in NOISE_DOMAINS]
    domain = urlparse(crawl["seed"]).hostname or crawl["seed"]
    results = {
        "target": domain,
        "pages_fetched": crawl["stats"]["requested"],
        "count": len(emails),
        "emails": emails,
    }
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        if emails:
            print(render_rows(emails, columns=["email", "source"]))
        else:
            note("no email addresses found in the crawled pages")
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "emails", domain, results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "emails",
        parents=[common_flags()],
        help="extract publicly listed email addresses (mailto + text)",
        description="Email harvester — addresses the site itself publishes, "
                    "including lightly obfuscated forms.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="emails", parents=[common_flags()],
        description="Email harvester (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
