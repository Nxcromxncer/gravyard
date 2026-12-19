#!/usr/bin/env python3
"""gravyard crawler engine — the generic site crawler.

Breadth-first or depth-first traversal within a strict scope:

- seeds: one URL; scope is that host (registrable domain with --subdomains)
- robots.txt honoured by default (``--no-robots`` to override, lab targets)
- per-host rate limiting, bounded depth/page/size budgets
- every page feeds the extraction pipeline: links, emails, social handles,
  query parameters, assets (scripts/styles/images/iframes) and JS files

Passive-ish: GET requests only, nothing submitted, nothing fuzzed.

Examples:
    gravyard crawler crawl https://in-scope.example --depth 3
    gravyard crawler crawl https://in-scope.example --mode dfs --max-pages 100
    python crawler/engine/crawler.py https://localhost:8000 --json
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success, warn

from crawler.core.html_extract import extract_page, is_html_content_type, resolve_urls
from crawler.core.rate_limiter import RateLimiter
from crawler.core.request_manager import RequestManager
from crawler.core.scope_manager import ScopeManager
from crawler.core.storage import ResultStore
from crawler.engine.robots import DEFAULT_UA_TOKEN, fetch_robots
from crawler.engine.url_manager import BfsFrontier, DfsFrontier, normalize

MAX_DEPTH = 3
MAX_PAGES = 50


class SiteCrawler:
    """The traversal core. `frontier_cls` picks BFS (queue) or DFS (stack)."""

    def __init__(
        self,
        seed: str,
        *,
        mode: str = "bfs",
        max_depth: int = MAX_DEPTH,
        max_pages: int = MAX_PAGES,
        delay: float = 0.5,
        timeout: float = 15.0,
        respect_robots: bool = True,
        include_subdomains: bool = False,
        allow_private: bool = False,
        user_agent: str | None = None,
        max_retries: int = 1,
    ):
        self.seed = seed if "://" in seed else f"https://{seed}"
        self.mode = mode.lower()
        self.max_depth = max(0, int(max_depth))
        self.max_pages = max(1, int(max_pages))
        self.respect_robots = respect_robots
        self.frontier = (DfsFrontier if self.mode == "dfs" else BfsFrontier)()
        self.scope = ScopeManager(
            [self.seed],
            include_subdomains=include_subdomains,
            allow_private=allow_private,
        )
        self.limiter = RateLimiter(delay)
        self.rm = RequestManager(
            timeout=timeout, delay=delay, scope=self.scope, limiter=self.limiter,
            user_agent=user_agent, max_retries=max_retries,
        )
        self.seen: set[str] = set()
        self.skipped: list[dict] = []
        self.pages: list[dict] = []
        self.emails: list[dict] = []
        self.socials: list[dict] = []
        self.params: dict[str, dict] = {}
        self.assets: dict[str, list] = {
            "scripts": [], "stylesheets": [], "images": [], "iframes": [], "other": [],
        }
        self.js_files: list[str] = []
        self.robots = None
        self.started = time.monotonic()

    # -- frontier helpers --------------------------------------------------

    def _enqueue(self, url: str, depth: int) -> None:
        # normalize only joins against the seed for relative hrefs
        canonical = normalize(url, base_url=self.seed if "://" not in url else "")
        if canonical is None or canonical in self.seen:
            return
        allowed, reason = self.scope.allows(canonical)
        if not allowed:
            self.skipped.append({"url": canonical, "depth": depth, "reason": reason})
            self.seen.add(canonical)
            return
        if self.robots is not None and not self.robots.can_fetch(
            canonical, DEFAULT_UA_TOKEN
        ):
            self.skipped.append({"url": canonical, "depth": depth,
                                 "reason": "disallowed by robots.txt"})
            self.seen.add(canonical)
            return
        self.frontier.add(canonical, depth)

    def _enqueue_many(self, urls: list[str], depth: int) -> None:
        for url in urls:
            self._enqueue(url, depth)

    # -- per-page extraction ----------------------------------------------

    def _record_assets(self, page_url: str, parsed: dict) -> None:
        registrable = self.scope.domains
        buckets = (
            ("scripts", parsed["scripts"], "js_files"),
            ("stylesheets", parsed["stylesheets"], None),
            ("images", parsed["images"], None),
            ("iframes", parsed["iframes"], None),
        )
        for bucket, raw_urls, second in buckets:
            for absolute in resolve_urls(raw_urls, page_url):
                host = urlparse(absolute).hostname or ""
                internal = registrable and (
                    host in self.scope.seed_hosts
                    or any(host.endswith(f".{d}") or host == d for d in registrable)
                )
                entry = {"url": absolute, "internal": bool(internal)}
                if entry not in self.assets[bucket]:
                    self.assets[bucket].append(entry)
                if second == "js_files" and internal and absolute not in self.js_files:
                    self.js_files.append(absolute)
        # feed/frame references that are neither script nor style
        for absolute in resolve_urls(
            [l["href"] for l in parsed["links"]], page_url
        ):
            if not urlparse(absolute).path or "." not in urlparse(absolute).path.split("/")[-1]:
                continue
            ext = urlparse(absolute).path.rsplit(".", 1)[-1].lower()
            if ext in ("xml", "rss", "atom", "json") and urlparse(absolute).path != "/sitemap.xml":
                entry = {"url": absolute, "internal": True}
                if entry not in self.assets["other"]:
                    self.assets["other"].append(entry)

    def _record_params(self, url: str) -> None:
        query = urlparse(url).query
        if not query:
            return
        for pair in query.split("&"):
            name = pair.split("=", 1)[0].lower()
            if not name:
                continue
            bucket = self.params.setdefault(name, {"count": 0, "sample_urls": []})
            bucket["count"] += 1
            if url not in bucket["sample_urls"] and len(bucket["sample_urls"]) < 3:
                bucket["sample_urls"].append(url)

    def _collect_emails_socials(self, page_url: str, parsed: dict) -> None:
        from crawler.extraction.email_harvester import extract_emails_from_page
        from crawler.extraction.social_harvester import extract_social

        for email in extract_emails_from_page(parsed, page_url):
            if email not in [e["email"] for e in self.emails]:
                self.emails.append({"email": email, "source": page_url})
        for handle in extract_social(parsed, page_url):
            key = (handle["platform"], handle["handle"])
            if key not in [(s["platform"], s["handle"]) for s in self.socials]:
                self.socials.append(handle)

    # -- main loop ---------------------------------------------------------

    def crawl(self) -> dict:
        from crawler.extraction.email_harvester import normalize_mailtos

        self._enqueue(self.seed, 0)
        if self.respect_robots:
            self.robots = fetch_robots(self.seed, self.rm)
            delay = self.robots.crawl_delay(DEFAULT_UA_TOKEN)
            if delay:
                self.limiter.set_delay(urlparse(self.seed).hostname or "", delay)
                note(f"robots.txt Crawl-delay: {delay}s — applying")

        fetched = 0
        while fetched < self.max_pages:
            item = self.frontier.pop()
            if item is None:
                break
            url, depth = item
            if url in self.seen:
                continue
            self.seen.add(url)
            response = self.rm.get(url)
            fetched += 1
            page = {
                "url": url,
                "depth": depth,
                "status": response.status,
                "content_type": response.content_type(),
                "length": len(response.body),
                "error": response.error,
                "redirects": [f"{code} {loc}" for code, loc in response.redirects],
            }
            if response.redirects:
                page["final_url"] = response.url
            if not response.ok:
                self.pages.append(page)
                continue
            if is_html_content_type(response.content_type()) or \
                    b"html" in response.body[:512].lower():
                parsed = extract_page(response.text)
                page["title"] = parsed["title"]
                self._record_assets(url, parsed)
                self._record_params(url)
                self._collect_emails_socials(url, {
                    **parsed,
                    "mailtos": normalize_mailtos(parsed["mailtos"]),
                })
                if depth < self.max_depth:
                    child_links = [
                        link["href"] for link in parsed["links"]
                        if link["href"] and not link["href"].lower().startswith(("mailto:", "tel:", "javascript:"))
                    ]
                    self._enqueue_many(child_links, depth + 1)
            self.pages.append(page)

        elapsed = time.monotonic() - self.started
        stats = {
            "requested": fetched,
            "succeeded": sum(1 for p in self.pages if p["status"] == 200 and not p["error"]),
            "failed": sum(1 for p in self.pages if p["error"] or p["status"] >= 400),
            "skipped": len(self.skipped),
            "queued_remaining": len(self.frontier),
            "elapsed_s": round(elapsed, 2),
        }
        return {
            "seed": self.seed,
            "mode": self.mode,
            "max_depth": self.max_depth,
            "max_pages": self.max_pages,
            "robots": self.robots.to_record() if self.robots else {"found": False,
                                                                  "respected": False},
            "stats": stats,
            "pages": self.pages,
            "skipped": self.skipped,
            "emails": self.emails,
            "social_handles": self.socials,
            "params": self.params,
            "assets": self.assets,
            "js_files": self.js_files,
        }


def collect_crawl(url: str, mode: str = "bfs", **kwargs) -> dict:
    """Run one crawl and return the full result dict (library entry point)."""
    crawler = SiteCrawler(url, mode=mode, **kwargs)
    try:
        return crawler.crawl()
    finally:
        crawler.rm.close()


# -- CLI -------------------------------------------------------------------

def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", help="seed URL (scheme optional)")
    parser.add_argument("--depth", type=int, default=MAX_DEPTH,
                        help=f"max link depth (default {MAX_DEPTH})")
    parser.add_argument("--max-pages", type=int, default=MAX_PAGES,
                        help=f"max pages fetched (default {MAX_PAGES})")
    parser.add_argument("--mode", choices=["bfs", "dfs"], default="bfs",
                        help="traversal order (default bfs)")
    parser.add_argument("--delay", type=float, default=0.5,
                        help="min seconds between requests per host (default 0.5)")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--subdomains", action="store_true",
                        help="broaden scope to the registrable domain")
    parser.add_argument("--allow-private", action="store_true",
                        help="allow private/loopback targets (lab servers only)")
    parser.add_argument("--no-robots", action="store_true",
                        help="ignore robots.txt (lab servers only)")
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true",
                        help="skip writing crawl.json to the result store")


def print_summary(results: dict) -> None:
    print(render_record(results["stats"]))
    if results["emails"]:
        print()
        print(render_rows(results["emails"], columns=["email", "source"]))
    if results["pages"]:
        note(f"{len(results['pages'])} page record(s) — use --json for full data "
             f"(links, assets, params, skipped URLs)")


def run(args: argparse.Namespace) -> int:
    if args.depth < 0 or args.max_pages < 1:
        fail("--depth must be >= 0 and --max-pages >= 1")
    if not args.allow_private:
        from crawler.core.scope_manager import host_is_private
        host = urlparse(args.url if "://" in args.url else f"https://{args.url}").hostname or ""
        if host_is_private(host):
            warn(f"{host} is a private address — add --allow-private for lab targets")
            fail("private target refused (SSRF guard); use --allow-private if this is your lab")
    results = collect_crawl(
        args.url,
        mode=args.mode,
        max_depth=args.depth,
        max_pages=args.max_pages,
        delay=args.delay,
        timeout=args.timeout,
        respect_robots=not args.no_robots,
        include_subdomains=args.subdomains,
        allow_private=args.allow_private,
    )
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print_summary(results)
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "crawl", urlparse(results["seed"]).hostname or results["seed"], results)
    if path:
        success(f"saved {path}")
    if results["stats"]["failed"]:
        warn(f"{results['stats']['failed']} request(s) failed")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "crawl",
        parents=[common_flags()],
        help="BFS/DFS site crawler with robots + scope + rate limiting",
        description="Generic site crawler — depth/page bounded, robots-aware, "
                    "in-scope only. Feeds emails/socials/params/assets extraction.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="crawl",
        parents=[common_flags()],
        description="Generic site crawler (authorized use only).",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
