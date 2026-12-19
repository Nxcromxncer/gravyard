#!/usr/bin/env python3
"""Directory & file brute-forcer — a small gobuster for your lab.

Requests candidates from a wordlist against a base URL and reports
everything that does not look like a 404. Soft-404 handling is built in:
a random probe path establishes the server's "not found" signature
(status + body size) and matching candidates are filtered, which is what
keeps results usable against sloppy apps that return 200 for everything.

AUTHORIZED USE: this sends one request per candidate (plus extensions) —
point it ONLY at lab apps you run or targets in your written scope.

Examples:
    gravyard webtest dirbrute --url http://localhost:8080
    gravyard webtest dirbrute --url http://localhost:8080 \
        --wordlist /usr/share/wordlists/dirb/common.txt --extensions php,bak
    gravyard webtest dirbrute --url http://localhost:8080 --show-all --json
"""
from __future__ import annotations

import argparse
import json
import secrets
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.logging import get_logger
from core.output import fail, note, render_record, render_rows, success, warn
from webtest import http_client

log = get_logger("gravyard.dirbrute")

REPORT_STATUSES = {200, 201, 203, 204, 301, 302, 307, 308, 401, 403, 405}
SOFT404_TOLERANCE = 16

DEFAULT_WORDLIST = """admin administrator adminpanel adm panel console dashboard manager
login logout signin signup register user users account accounts profile
api api/v1 api/v2 graphql rest soap
wp-admin wp-login.php wp-content wp-includes xmlrpc.php wp-config.php
phpmyadmin adminer adminer.php pma mysql sql setup install installer
config configuration conf settings .env .env.local .git .git/config .git/HEAD
.svn .svn/entries .htaccess .htpasswd .DS_Store .bash_history id_rsa
backup backups backup.zip backup.tar.gz backup.sql dump dump.sql db.sql database.sql
old new test dev development staging beta demo sandbox tmp temp
uploads upload files file downloads download media images img assets static content
server-status server-info info.php phpinfo.php test.php cgi-bin
robots.txt sitemap.xml crossdomain.xml security.txt humans.txt favicon.ico
jenkins actuator swagger swagger-ui openapi.json api-docs
metrics health healthz status ping debug trace
include includes inc lib library src source app apps core vendor
certificates cert key private keys logs log log.txt error.log access.log
mail webmail email smtp forum board shop store cart order payment
""".split()


def build_candidates(words: list[str], extensions: list[str]) -> list[str]:
    """words first, then word.ext variants — ordered, de-duplicated."""
    candidates: list[str] = []
    seen: set[str] = set()
    for word in words:
        if word and word not in seen:
            seen.add(word)
            candidates.append(word)
    for word in words:
        for ext in extensions:
            variant = f"{word}.{ext}"
            if variant not in seen:
                seen.add(variant)
                candidates.append(variant)
    return candidates


def classify(status: int, size: int, baseline: tuple[int, int]) -> str:
    """Verdict for one response vs the soft-404 baseline — pure, testable."""
    base_status, base_size = baseline
    if status in REPORT_STATUSES and not (status == base_status
                                          and abs(size - base_size) <= SOFT404_TOLERANCE):
        return "found"
    if status == base_status and abs(size - base_size) <= SOFT404_TOLERANCE:
        return "soft-404"
    return "skipped"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True, help="base URL (e.g. http://localhost:8080)")
    parser.add_argument("--wordlist", type=Path, help="candidate names, one per line "
                        "(default: built-in list)")
    parser.add_argument("--extensions", default="", help="comma-separated extras to append (e.g. php,bak)")
    parser.add_argument("--threads", type=int, default=10, help="parallel workers (default 10)")
    parser.add_argument("--timeout", type=float, default=6.0)
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification")
    parser.add_argument("--show-all", action="store_true", help="include soft-404 and skipped rows")


def run(args: argparse.Namespace) -> int:
    base = args.url.rstrip("/")
    if "://" not in base:
        fail(f"--url must include the scheme (http:// or https://): {args.url!r}")
    words = list(DEFAULT_WORDLIST)
    if args.wordlist:
        if not args.wordlist.is_file():
            fail(f"no such wordlist: {args.wordlist}")
        words = [line.strip().lstrip("/") for line in
                 args.wordlist.read_text(errors="replace").splitlines() if line.strip()]
    extensions = [e.strip().lstrip(".") for e in args.extensions.split(",") if e.strip()]
    if args.threads < 1:
        fail("--threads must be >= 1")

    candidates = build_candidates(words, extensions)
    probe = f"gravyard-soft404-{secrets.token_hex(8)}"
    try:
        baseline_response = http_client.request(f"{base}/{probe}", timeout=args.timeout,
                                                insecure=args.insecure)
    except ConnectionError as exc:
        fail(str(exc))
    baseline = (baseline_response.status, len(baseline_response.body))
    if baseline[0] != 404:
        warn(f"probe path returns HTTP {baseline[0]} (not 404) — results are filtered by "
             "response size; verify hits manually or use --show-all")

    urls = [f"{base}/{candidate}" for candidate in candidates]
    started = time.monotonic()
    rows: list[dict] = []
    counts = {"found": 0, "soft-404": 0, "skipped": 0, "error": 0}

    def fetch(url: str):
        try:
            return http_client.request(url, timeout=args.timeout, insecure=args.insecure)
        except ConnectionError as exc:
            log.debug("%s: %s", url, exc)
            return None

    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        for candidate, response in zip(candidates, pool.map(fetch, urls)):
            if response is None:
                counts["error"] += 1
                if args.show_all:
                    rows.append({"path": f"/{candidate}", "status": "-", "size": "-",
                                 "verdict": "error"})
                continue
            verdict = classify(response.status, len(response.body), baseline)
            counts[verdict] = counts.get(verdict, 0) + 1
            if verdict == "found" or args.show_all:
                rows.append({"path": f"/{candidate}", "status": response.status,
                             "size": len(response.body), "verdict": verdict})

    elapsed = time.monotonic() - started
    summary = {
        "url": base, "requested": len(candidates),
        "found": counts["found"], "soft-404": counts["soft-404"],
        "skipped": counts["skipped"], "errors": counts["error"],
        "seconds": round(elapsed, 1),
    }
    log.info("%s candidates in %.1fs (%s/s)", len(candidates), elapsed,
             f"{len(candidates) / max(elapsed, 1e-9):,.0f}")
    if args.json:
        print(json.dumps({**summary, "results": rows}, indent=2))
    else:
        print(render_record(summary))
        if rows:
            print()
            print(render_rows(rows, columns=["verdict", "status", "size", "path"]))
    if counts["found"]:
        success(f"{counts['found']} path(s) found — verify each manually within your scope")
    else:
        note("nothing found beyond the baseline — try a bigger wordlist or --extensions")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "dirbrute",
        parents=[common_flags()],
        help="directory/file brute-forcer with soft-404 triage",
        description="Wordlist-driven directory and file discovery with soft-404 baseline filtering.",
        epilog="AUTHORIZED USE: lab apps you run, or written-permission targets. See SCOPE.md.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dirbrute",
        description="Wordlist-driven directory and file discovery with soft-404 baseline filtering.",
        epilog="AUTHORIZED USE: lab apps you run, or written-permission targets.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
