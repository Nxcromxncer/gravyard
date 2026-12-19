#!/usr/bin/env python3
"""Wayback Machine explorer — historical snapshots from the Internet Archive.

Uses the public CDX API (no auth, no extra deps):
    snapshots <url-or-domain>   list captures (urlkey-collapsed, oldest-newest)
    get <url>                   fetch the content of the closest snapshot
                                (or a specific one with --timestamp)

Passive: public archive queries.

Examples:
    gravyard crawler wayback example.org
    gravyard crawler wayback example.org --limit 100 --from 2015 --to 2020
    gravyard crawler wayback get https://example.org/old-page --timestamp 2019
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import quote, urlencode

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success

from crawler.core.html_extract import html_to_text
from crawler.core.request_manager import RequestManager
from crawler.core.storage import ResultStore

CDX_URL = "https://web.archive.org/cdx/search/cdx"
AVAILABLE_URL = "https://archive.org/wayback/available"
SNAPSHOT_URL = "https://web.archive.org/web/{timestamp}id_/{original}"


def _cdx(target: str, *, limit: int = 200, from_ts: str = "", to_ts: str = "",
         timeout: float = 60.0) -> list[dict]:
    params = {
        "url": target if "://" in target else f"{target}/*",
        "output": "json",
        "fl": "timestamp,original,statuscode,mimetype",
        "collapse": "urlkey",
        "limit": str(max(1, min(limit, 5000))),
    }
    if from_ts:
        params["from"] = from_ts
    if to_ts:
        params["to"] = to_ts
    rm = RequestManager(timeout=timeout, max_retries=0, delay=1.0)
    try:
        response = rm.get(f"{CDX_URL}?{urlencode(params)}")
    finally:
        rm.close()
    if not response.ok:
        raise ValueError(f"CDX API failed: {response.error or response.status}")
    try:
        rows = response.json()
    except ValueError as exc:
        raise ValueError(f"CDX API returned non-JSON: {exc}") from exc
    if not isinstance(rows, list) or len(rows) < 2:
        return []
    header, entries = rows[0], rows[1:]
    return [dict(zip(header, row)) for row in entries]


def snapshots(target: str, **kwargs) -> dict:
    entries = _cdx(target, **kwargs)
    mimetypes: dict[str, int] = {}
    for entry in entries:
        mime = entry.get("mimetype") or "unknown"
        mimetypes[mime] = mimetypes.get(mime, 0) + 1
    return {
        "target": target,
        "snapshot_count": len(entries),
        "first": entries[0] if entries else None,
        "last": entries[-1] if entries else None,
        "mimetypes": mimetypes,
        "snapshots": entries,
    }


def closest_snapshot(url: str, timestamp: str = "", timeout: float = 30.0) -> dict | None:
    rm = RequestManager(timeout=timeout, max_retries=0, delay=1.0)
    try:
        response = rm.get(f"{AVAILABLE_URL}?url={quote(url, safe='')}"
                          + (f"&timestamp={timestamp}" if timestamp else ""))
    finally:
        rm.close()
    if not response.ok:
        return None
    try:
        data = response.json()
    except ValueError:
        return None
    return (data.get("archived_snapshots") or {}).get("closest")


def get_snapshot(url: str, timestamp: str = "", timeout: float = 60.0) -> dict:
    closest = closest_snapshot(url, timestamp, timeout)
    if not closest or not closest.get("timestamp"):
        raise ValueError(f"no Wayback snapshot found for {url}")
    snapshot_url = SNAPSHOT_URL.format(timestamp=closest["timestamp"],
                                       original=closest["url"])
    rm = RequestManager(timeout=timeout, max_retries=0, delay=1.0)
    try:
        response = rm.get(snapshot_url)
    finally:
        rm.close()
    if not response.ok:
        raise ValueError(f"snapshot fetch failed: {response.error or response.status}")
    content_type = response.content_type()
    text = response.text if "html" in content_type or "text" in content_type else ""
    return {
        "url": url,
        "snapshot_url": snapshot_url,
        "timestamp": closest["timestamp"],
        "content_type": content_type,
        "size": len(response.body),
        "text": html_to_text(text)[:100_000] if text else "",
    }


def _split_action(args, default: str, actions: tuple[str, ...]) -> tuple[str, str]:
    """Support both `wayback <target>` and `wayback <action> <target>`."""
    if args.rest is None:
        if args.first in actions:
            return args.first, ""
        return default, args.first or ""
    if args.first not in actions:
        fail(f"unknown action: {args.first} (choose from {', '.join(actions)})")
    return args.first, args.rest


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("first", nargs="?", metavar="target-or-action",
                        help="URL/domain (default action), or an action")
    parser.add_argument("rest", nargs="?", metavar="target",
                        help="URL/domain when an action is given")
    parser.add_argument("--timestamp", default="",
                        help="preferred snapshot date for 'get' (e.g. 2019)")
    parser.add_argument("--limit", type=int, default=200)
    parser.add_argument("--from", dest="from_ts", default="", help="CDX from= (e.g. 2015)")
    parser.add_argument("--to", dest="to_ts", default="", help="CDX to=")
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    action, target = _split_action(args, "snapshots", ("snapshots", "get"))
    if not target:
        fail("wayback needs a target: url or domain")
    try:
        if action == "snapshots":
            results = snapshots(target, limit=args.limit,
                                from_ts=args.from_ts, to_ts=args.to_ts,
                                timeout=args.timeout)
        else:
            results = get_snapshot(target, args.timestamp, args.timeout)
    except ValueError as exc:
        fail(str(exc))
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    elif action == "snapshots":
        print(render_record({k: results[k] for k in
                             ("target", "snapshot_count", "first", "last", "mimetypes")}))
        if results["snapshots"]:
            print()
            print(render_rows(results["snapshots"][:args.limit]))
    else:
        print(render_record({k: results[k] for k in
                             ("url", "snapshot_url", "timestamp", "content_type", "size")}))
        if results["text"]:
            print()
            print(results["text"][:1500])
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "wayback", target, results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "wayback",
        parents=[common_flags()],
        help="historical snapshots via the Wayback Machine CDX API",
        description="Wayback Machine explorer — list captures for a domain/URL "
                    "or fetch a snapshot's original content. Usage: `wayback "
                    "<target>` or `wayback get <url>`.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="wayback", parents=[common_flags()],
        description="Wayback Machine explorer (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
