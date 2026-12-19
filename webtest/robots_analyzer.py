#!/usr/bin/env python3
"""robots.txt analyzer: read the site's own map of what it hides.

robots.txt is public by design, but it is also a list of paths the site
thinks are interesting — admin panels, private areas, staging copies. This
tool parses the directives, flags paths worth testing (admin, backup,
config...), surfaces sitemaps, and notes a blanket Disallow: /.

Passive: one GET against in-scope targets.

Examples:
    gravyard webtest robots --url https://in-scope.example
    gravyard webtest robots --url http://localhost:8000 --all
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success, warn
from webtest import http_client

INTERESTING_RE = re.compile(
    r"admin|login|signin|auth|private|internal|secret|backup|dump|config|\.env|\.git|"
    r"debug|test|staging|dev|api|token|panel|manage|root|shell|db|database|phpmyadmin|"
    r"wp-admin|administrator|cpanel|jenkins|actuator",
    re.IGNORECASE,
)


def parse_robots(text: str) -> dict:
    """Parse robots.txt directives — pure, unit-testable.

    Groups are keyed by user-agent; unknown lines (Sitemap, Crawl-delay at
    file scope) are kept in `other`.
    """
    groups: list[dict] = []
    other: list[dict] = []
    current: dict | None = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        field, _, value = line.partition(":")
        field, value = field.strip().lower(), value.strip()
        if field == "user-agent":
            current = {"agents": [value], "allow": [], "disallow": [], "crawl_delay": None}
            if groups and groups[-1]["agents"] == [value]:
                current = groups[-1]  # extend the previous group
            else:
                groups.append(current)
        elif field in ("allow", "disallow"):
            if current is None:
                current = {"agents": ["*"], "allow": [], "disallow": [], "crawl_delay": None}
                groups.append(current)
            (current["allow"] if field == "allow" else current["disallow"]).append(value)
        elif field == "crawl-delay" and current is not None:
            current["crawl_delay"] = value
        else:
            other.append({"field": field, "value": value})
    return {"groups": groups, "other": other}


def interesting_paths(parsed: dict) -> list[dict]:
    paths = []
    seen = set()
    for group in parsed["groups"]:
        for directive in ("disallow", "allow"):
            for path in group[directive]:
                if not path or path in seen:
                    continue
                seen.add(path)
                if INTERESTING_RE.search(path):
                    paths.append({"path": path, "directive": directive,
                                  "agents": ", ".join(group["agents"]), "interesting": "yes"})
    return paths


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True, help="site base URL")
    parser.add_argument("--all", action="store_true", help="list every directive, not only interesting ones")


def run(args: argparse.Namespace) -> int:
    base = args.url.rstrip("/")
    try:
        response = http_client.request(base + "/robots.txt", timeout=10, follow=True)
    except ConnectionError as exc:
        fail(str(exc))
    if response.status != 200 or "<html" in response.text[:200].lower():
        warn(f"no robots.txt at {base}/robots.txt — site declares no crawler rules")
        print(render_record({"found": False}, fmt="json" if args.json else "table"))
        return 0

    parsed = parse_robots(response.text)
    sitemaps = [entry["value"] for entry in parsed["other"] if entry["field"] == "sitemap"]
    highlights = interesting_paths(parsed)
    blanket = any(group["disallow"] == ["/"] and "*" in group["agents"] for group in parsed["groups"])

    record = {
        "found": True,
        "user_agent_groups": len(parsed["groups"]),
        "sitemaps": sitemaps,
        "interesting_paths": len(highlights),
        "blocks_everything": blanket,
    }
    if args.json:
        print(json.dumps({**record, "parsed": parsed, "highlights": highlights}, indent=2))
        return 0
    print(render_record(record))
    if blanket:
        blanket_note = ("Disallow: / for all agents — the site asks not to be crawled at all; "
                        "respect that outside your scope")
        warn(blanket_note)
    if highlights:
        print()
        print(render_rows(highlights))
        warn("interesting paths declared in robots.txt — test them only within your authorized scope")
    else:
        success("no obviously interesting paths declared")
    if sitemaps:
        note(f"{len(sitemaps)} sitemap(s) declared — good crawl targets for the site's own structure")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "robots",
        parents=[common_flags()],
        help="parse robots.txt: directives, sitemaps, interesting paths",
        description="robots.txt analyzer — declared crawler rules and the paths they hint at.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="robots",
        description="robots.txt analyzer — declared crawler rules and the paths they hint at.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
