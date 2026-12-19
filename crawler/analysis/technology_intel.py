#!/usr/bin/env python3
"""Technology intelligence — CMS, frameworks and web tech from public signals.

One page fetch + response headers, no active probing: server banners,
X-Powered-By, generator meta, script/style paths, cookie names, and HTML
markers for common CMSs/frameworks/analytics. Versions are reported only
when the target itself publishes them in a header or markup.

Complements `webtest fingerprint` (which is audit-oriented); this one is
inventory-oriented and feeds the crawler report.

Examples:
    gravyard crawler tech https://in-scope.example
    gravyard crawler tech https://in-scope.example --json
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
from core.output import fail, note, render_record, render_rows, success

from crawler.core.html_extract import extract_page
from crawler.core.request_manager import RequestManager
from crawler.core.scope_manager import ScopeManager
from crawler.core.storage import ResultStore

FINGERPRINTS = [
    # (technology, category, evidence pattern, applies to "path"|"html"|"cookie")
    ("WordPress", "cms", r"wp-content|wp-includes|wp-json", "any"),
    ("Drupal", "cms", r"/sites/default/files|drupal", "any"),
    ("Joomla", "cms", r"/media/jui/|joomla", "any"),
    ("Shopify", "cms", r"cdn\.shopify\.com|shopify", "any"),
    ("Wix", "cms", r"static\.wixstatic|wix\.com", "any"),
    ("Squarespace", "cms", r"squarespace", "any"),
    ("Ghost", "cms", r"/ghost/|ghost-sdk", "any"),
    ("Next.js", "framework", r"_next/static|__NEXT_DATA__", "any"),
    ("Nuxt", "framework", r"_nuxt/|__NUXT__", "any"),
    ("React", "framework", r"react(-dom)?[.@-]|_reactListening", "any"),
    ("Vue", "framework", r"vue(\.runtime)?[.@-]|data-v-", "any"),
    ("Angular", "framework", r"ng-version|angular[.@-]", "any"),
    ("jQuery", "library", r"jquery[.\-]?(\d+\.\d+(\.\d+)?)?", "path"),
    ("Bootstrap", "library", r"bootstrap(\.min)?\.(css|js)", "path"),
    ("Tailwind CSS", "library", r"tailwind", "path"),
    ("Font Awesome", "library", r"font-?awesome", "path"),
    ("Google Tag Manager", "analytics", r"googletagmanager\.com/gtm\.js|GTM-", "any"),
    ("Google Analytics", "analytics", r"google-analytics\.com|gtag\(|UA-\d+|G-[A-Z0-9]{6,}", "any"),
    ("Matomo", "analytics", r"matomo|piwik", "any"),
    ("Cloudflare", "infra", r"cloudflare", "header"),
    ("Vercel", "infra", r"vercel", "header"),
    ("Netlify", "infra", r"netlify", "header"),
    ("Sentry", "monitoring", r"sentry", "any"),
]

VERSION_IN_NAME = re.compile(r"(\d+\.\d+(?:\.\d+)?)")


def detect(headers: dict, body: str, cookies: list[str] | None = None) -> dict:
    """Fingerprint from lower-cased headers + HTML body — pure, testable."""
    haystacks = {
        "headers": " ".join(f"{k}:{v}" for k, v in (headers or {}).items()),
        "html": body or "",
        "cookies": " ".join(cookies or []),
        "path": body or "",
    }
    found: dict[str, dict] = {}
    for tech, category, pattern, scope in FINGERPRINTS:
        regex = re.compile(pattern, re.IGNORECASE)
        for source, haystack in haystacks.items():
            if scope not in ("any", source):
                continue
            match = regex.search(haystack)
            if not match:
                continue
            entry = found.setdefault(tech, {
                "technology": tech, "category": category, "evidence": [],
            })
            snippet = haystack[max(0, match.start() - 20):match.end() + 20]
            evidence = f"{source}: …{snippet.strip()[:60]}…"
            if evidence not in entry["evidence"] and len(entry["evidence"]) < 3:
                entry["evidence"].append(evidence)
            break
    # published version banners only
    exposed = []
    for header in ("server", "x-powered-by", "x-generator", "x-drupal-cache",
                   "x-vercel-id"):
        value = (headers or {}).get(header)
        if value:
            exposed.append({header: value[:80]})
    for tech, entry in found.items():
        for evidence in entry["evidence"]:
            version = VERSION_IN_NAME.search(evidence)
            if version:
                entry["version"] = version.group(1)
                break
    return {
        "technologies": sorted(found.values(),
                               key=lambda e: (e["category"], e["technology"])),
        "exposed_versions": exposed,
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", help="page URL to fingerprint")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--delay", type=float, default=0.5)
    parser.add_argument("--allow-private", action="store_true")
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    seed = args.url if "://" in args.url else f"https://{args.url}"
    scope = ScopeManager([seed], allow_private=args.allow_private)
    rm = RequestManager(delay=args.delay, timeout=args.timeout, scope=scope)
    try:
        response = rm.get(seed)
    finally:
        rm.close()
    if not response.ok:
        fail(f"fetch failed: {response.error or response.status}")
    parsed = extract_page(response.text)
    results = detect(response.headers, response.text,
                     [c for c in response.header("set-cookie").split("; ")
                      if "=" in c])
    results["url"] = response.url or seed
    results["generator_meta"] = parsed.get("generator", "")
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        rows = results["technologies"]
        print(render_record({"url": results["url"],
                             "technologies": len(rows),
                             "generator": results["generator_meta"] or "(none)",
                             "exposed_versions": results["exposed_versions"] or "(none)"}))
        if rows:
            print()
            print(render_rows(rows, columns=["category", "technology",
                                             "version", "evidence"]))
        else:
            note("no known technology markers found")
    host = urlparse(seed).hostname or seed
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "tech", host, results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "tech",
        parents=[common_flags()],
        help="identify CMS/frameworks/tech from headers and markup",
        description="Technology intelligence — passive inventory from one page "
                    "fetch (banners, generator, script paths, HTML markers).",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tech", parents=[common_flags()],
        description="Technology intelligence (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
