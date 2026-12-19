#!/usr/bin/env python3
"""Social media OSINT aggregator — public profile existence and data.

Given a handle, checks whether matching public profiles exist across major
platforms. Where an official, keyless public API exists (GitHub, Reddit,
GitLab), basic public profile data is pulled; platforms behind login walls
are reported as "unknown" rather than guessed.

Only public data, official endpoints, a handful of requests per platform.

Examples:
    gravyard crawler social-osint somehandle
    gravyard crawler social-osint somehandle --platforms github,reddit --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import quote

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success

from crawler.core.request_manager import RequestManager
from crawler.core.storage import ResultStore

HANDLE_RE = r"^[A-Za-z0-9._@\-]{2,64}$"

# platform -> profile URL template; {h} is the handle
PLATFORMS: dict[str, str] = {
    "github": "https://github.com/{h}",
    "x": "https://x.com/{h}",
    "instagram": "https://www.instagram.com/{h}/",
    "tiktok": "https://www.tiktok.com/@{h}",
    "reddit": "https://www.reddit.com/user/{h}/",
    "gitlab": "https://gitlab.com/{h}",
    "telegram": "https://t.me/{h}",
    "keybase": "https://keybase.io/{h}",
    "medium": "https://medium.com/@{h}",
    "pinterest": "https://www.pinterest.com/{h}/",
    "bluesky": "https://bsky.app/profile/{h}",
    "mastodon": "https://mastodon.social/@{h}",
}

# platforms where a 200 on a missing profile is common → treat as unknown
LOGIN_WALLS = {"instagram", "tiktok"}

# official public JSON APIs
PUBLIC_APIS = {
    "github": "https://api.github.com/users/{h}",
    "reddit": "https://www.reddit.com/users/{h}/about.json",
    "gitlab": "https://gitlab.com/api/v4/users?username={h}",
}


def _api_summary(platform: str, response) -> dict:
    try:
        data = response.json()
    except ValueError:
        return {}
    if platform == "github" and isinstance(data, dict):
        return {"name": data.get("name"), "bio": data.get("bio"),
                "public_repos": data.get("public_repos"),
                "followers": data.get("followers"),
                "created": data.get("created_at")}
    if platform == "reddit" and isinstance(data, dict):
        payload = data.get("data") or {}
        return {"name": payload.get("name"), "verified": payload.get("verified"),
                "comment_karma": payload.get("comment_karma"),
                "link_karma": payload.get("link_karma"),
                "created": payload.get("created_utc")}
    if platform == "gitlab" and isinstance(data, list):
        if data:
            return {"name": data[0].get("name"), "state": data[0].get("state"),
                    "created": data[0].get("created_at")}
    return {}


def check_platform(platform: str, handle: str, rm: RequestManager) -> dict:
    profile_url = PLATFORMS[platform].format(h=quote(handle, safe=""))
    result: dict = {"platform": platform, "url": profile_url}
    response = rm.get(profile_url)
    if response.status == 200:
        result["exists"] = "maybe" if platform in LOGIN_WALLS else "likely"
    elif response.status == 404:
        result["exists"] = "no"
    else:
        result["exists"] = "unknown"
        result["status"] = response.status
    api = PUBLIC_APIS.get(platform)
    if api and result["exists"] != "no":
        api_response = rm.get(api.format(h=quote(handle, safe="")))
        if api_response.ok:
            summary = _api_summary(platform, api_response)
            if summary:
                result["api_data"] = summary
                result["exists"] = "yes"
    return result


def lookup(handle: str, platforms: list[str], rm: RequestManager) -> list[dict]:
    return [check_platform(platform, handle, rm) for platform in platforms]


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("handle", help="username/handle to look for")
    parser.add_argument("--platforms", default=",".join(list(PLATFORMS)[:8]),
                        help="comma list (default: first 8)")
    parser.add_argument("--list-platforms", action="store_true")
    parser.add_argument("--delay", type=float, default=1.0)
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    import re
    if args.list_platforms:
        for platform in PLATFORMS:
            note(platform)
        return 0
    if not re.match(HANDLE_RE, args.handle):
        fail(f"not a plausible handle: {args.handle!r}")
    platforms = [p.strip().lower() for p in args.platforms.split(",") if p.strip()]
    unknown = [p for p in platforms if p not in PLATFORMS]
    if unknown:
        fail(f"unsupported platform(s): {', '.join(unknown)} — "
             f"use --list-platforms")
    rm = RequestManager(timeout=args.timeout, max_retries=0, delay=args.delay)
    try:
        rows = lookup(args.handle, platforms, rm)
    finally:
        rm.close()
    results = {"handle": args.handle, "count": len(rows), "profiles": rows}
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_rows([{
            "platform": r["platform"], "exists": r["exists"],
            "url": r["url"]} for r in rows]))
        if any("api_data" in r for r in rows):
            print()
            for r in rows:
                if "api_data" in r:
                    note(f"{r['platform']}: {r['api_data']}")
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "social-osint", args.handle, results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "social-osint",
        parents=[common_flags()],
        help="public profile existence + data for a handle across platforms",
        description="Social OSINT aggregator — checks a handle against public "
                    "profile URLs and keyless official APIs (github/reddit/gitlab).",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="social-osint", parents=[common_flags()],
        description="Social OSINT aggregator (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
