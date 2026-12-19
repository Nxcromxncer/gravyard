#!/usr/bin/env python3
"""Recon aggregator — run the passive/keyless battery, then build the report.

This is the one-command OSINT sweep for a domain you are authorized to
research. It chains the tools that need no API keys, saves each result to
the store, and finishes with the markdown/HTML report:

    dns → whois → ct → ip → crawl-lite (emails/social/urls/tech/params) →
    sitemap → wayback → report

Each step is independent: a failure is recorded and the rest continue.
Tools needing keys (shodan/censys/breach/github-code) are intentionally not
run — add them yourself against your own accounts.

Examples:
    gravyard crawler recon example.org
    gravyard crawler recon example.org --max-pages 15 --html report.html
    gravyard crawler recon example.org --skip ct,wayback
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlparse

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import failure, note, render_record, success, warn

from crawler.core.scope_manager import ScopeManager, host_is_private
from crawler.core.storage import ResultStore
from crawler.domain import ct_explorer, dns_intel, ip_intel, whois_lookup
from crawler.engine.crawler import collect_crawl
from crawler.engine.sitemap import analyze_sitemap
from crawler.core.request_manager import RequestManager
from crawler.core.html_extract import extract_page
from crawler.analysis import technology_intel
from crawler.intelligence import wayback

STEPS = ("dns", "whois", "ct", "ip", "crawl", "sitemap", "wayback", "report")


def probe_base(domain: str, timeout: float = 15.0) -> str:
    """Return the scheme the site actually answers on (https first)."""
    rm = RequestManager(timeout=timeout, max_retries=0, delay=0.0)
    try:
        for scheme in ("https", "http"):
            if rm.get(f"{scheme}://{domain}/").ok:
                return f"{scheme}://{domain}"
    finally:
        rm.close()
    return f"https://{domain}"  # nothing answered — let steps report the errors


def _save(store: ResultStore, tool: str, domain: str, data: dict) -> None:
    path = store.save(tool, domain, data)
    if path:
        success(f"{tool}: saved {path}")


def run_step(step: str, domain: str, base_url: str, store: ResultStore,
             args) -> bool:
    """Run one step, saving results. Returns True when the step produced data."""
    if step == "dns":
        _save(store, "dns", domain, dns_intel.lookup_domain(domain))
        return True
    if step == "whois":
        try:
            _save(store, "whois", domain, whois_lookup.lookup(domain))
            return True
        except ValueError as exc:
            failure(f"whois: {exc}")
            return False
    if step == "ct":
        try:
            _save(store, "ct", domain, ct_explorer.lookup(domain))
            return True
        except ValueError as exc:
            failure(f"ct: {exc}")
            return False
    if step == "ip":
        try:
            _save(store, "ip", domain, ip_intel.lookup(domain, timeout=args.timeout))
            return True
        except ValueError as exc:
            failure(f"ip: {exc}")
            return False
    if step == "crawl":
        crawl = collect_crawl(
            base_url, mode="bfs", max_depth=1, max_pages=args.max_pages,
            delay=args.delay, timeout=args.timeout, allow_private=args.allow_private)
        _save(store, "crawl", domain, crawl)
        # derived views from the same fetched pages — no extra requests
        rm = RequestManager(timeout=args.timeout, scope=None, delay=args.delay)
        try:
            homepage = rm.get(base_url)
        finally:
            rm.close()
        if homepage.ok:
            parsed = extract_page(homepage.text)
            _save(store, "tech", domain, technology_intel.detect(
                homepage.headers, homepage.text))
        return True
    if step == "sitemap":
        rm = RequestManager(timeout=args.timeout, delay=args.delay)
        try:
            results = analyze_sitemap(base_url.rstrip("/") + "/sitemap.xml", rm)
        finally:
            rm.close()
        if results["url_count"] or not results["errors"]:
            _save(store, "sitemap", domain, results)
            return True
        failure(f"sitemap: {results['errors'][0]['error']}")
        return False
    if step == "wayback":
        try:
            snapshots = wayback.snapshots(domain, limit=args.wayback_limit,
                                          timeout=args.timeout)
            _save(store, "wayback", domain, snapshots)
            return True
        except ValueError as exc:
            failure(f"wayback: {exc}")
            return False
    if step == "report":
        from crawler.reporting import osint_report
        stored = store.load_all(domain)
        markdown = osint_report.build_markdown(domain, stored)
        report_path = store.dir_for(domain) / "report.md"
        report_path.write_text(markdown, encoding="utf-8")
        if args.html:
            Path(args.html).write_text(
                osint_report.markdown_to_html(markdown), encoding="utf-8")
            success(f"html report: {args.html}")
        success(f"report: {report_path}")
        return True
    return False


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("domain", help="domain you are authorized to research")
    parser.add_argument("--max-pages", type=int, default=10,
                        help="pages for the crawl-lite step (default 10)")
    parser.add_argument("--skip", default="",
                        help="comma list of steps to skip (dns,whois,ct,ip,crawl,sitemap,wayback)")
    parser.add_argument("--only", default="",
                        help="run only these steps (comma list)")
    parser.add_argument("--wayback-limit", type=int, default=200)
    parser.add_argument("--html", metavar="FILE", help="also write HTML report")
    parser.add_argument("--delay", type=float, default=0.5)
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--allow-private", action="store_true",
                        help="lab targets only")
    parser.add_argument("--out-dir", help="result storage directory override")


def run(args: argparse.Namespace) -> int:
    domain = args.domain.lower().rstrip(".")
    if "://" in domain:
        fail("pass a bare domain — recon picks the scheme itself")
    if not args.allow_private and host_is_private(domain):
        warn(f"{domain} is a private address — add --allow-private for lab targets")
        fail("private target refused (SSRF guard); use --allow-private if this is your lab")
    skip = {s.strip() for s in args.skip.split(",") if s.strip()}
    only = {s.strip() for s in args.only.split(",") if s.strip()} or set(STEPS)
    unknown = (skip | only) - set(STEPS)
    if unknown:
        fail(f"unknown step(s): {', '.join(sorted(unknown))}")
    base_url = probe_base(domain, args.timeout)
    store = ResultStore(args.out_dir)
    results: dict[str, bool] = {}
    for step in STEPS:
        if step not in only or step in skip:
            results[step] = False
            continue
        note(f"=== {step} ===")
        try:
            results[step] = run_step(step, domain, base_url, store, args)
        except Exception as exc:  # a step must never kill the sweep
            failure(f"{step}: {exc.__class__.__name__}: {exc}")
            results[step] = False
    summary = {"domain": domain, "steps": results,
               "output_dir": str(store.dir_for(domain))}
    if args.json:
        print(json.dumps(summary, indent=2, default=str))
    else:
        print(render_record(summary))
    note("next: add keyed tools (shodan/censys/breach/github) against your "
         "own accounts, then re-run `gravyard crawler report --target "
         f"{domain}`")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "recon",
        parents=[common_flags()],
        help="run the passive/keyless OSINT battery and build the report",
        description="OSINT aggregator — dns, whois, CT, IP, crawl-lite "
                    "(emails/social/tech), sitemap, wayback → markdown report. "
                    "Keyed tools are not run here.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="recon", parents=[common_flags()],
        description="Passive OSINT sweep + report (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
