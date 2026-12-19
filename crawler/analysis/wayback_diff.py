#!/usr/bin/env python3
"""Wayback diff analyzer — compare a historical snapshot with the current page.

Fetches the Wayback snapshot closest to --from (or the oldest available) and
the live page (or the snapshot closest to --to), strips HTML to text, and
produces a unified diff plus added/removed line counts. Shows what changed
since the archive point: new pages, removed content, wording shifts.

Passive: public archive + one live fetch.

Examples:
    gravyard crawler wayback-diff https://example.org/ --from 2019
    gravyard crawler wayback-diff https://example.org/ --from 2019 --to 2022 --format unified
"""
from __future__ import annotations

import argparse
import difflib
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, success

from crawler.core.html_extract import html_to_text
from crawler.core.request_manager import RequestManager
from crawler.core.storage import ResultStore
from crawler.intelligence import wayback

MAX_DIFF_LINES = 400


def _text_of(content: str, content_type: str) -> str:
    if "html" in content_type:
        return html_to_text(content)
    return content


def diff_versions(old_text: str, new_text: str, *,
                  unified: bool = False) -> dict:
    old_lines, new_lines = old_text.splitlines(), new_text.splitlines()
    diff = list(difflib.unified_diff(old_lines, new_lines,
                                     fromfile="old", tofile="new", lineterm=""))
    added = sum(1 for line in diff if line.startswith("+") and not line.startswith("+++"))
    removed = sum(1 for line in diff if line.startswith("-") and not line.startswith("---"))
    return {
        "lines_added": added,
        "lines_removed": removed,
        "changed": bool(added or removed),
        "similarity": round(difflib.SequenceMatcher(
            None, old_lines, new_lines).ratio(), 3),
        "unified_diff": diff if unified else diff[:MAX_DIFF_LINES],
        "diff_truncated": len(diff) > MAX_DIFF_LINES and not unified,
    }


def compare(url: str, *, from_ts: str = "", to_ts: str = "",
            timeout: float = 60.0, unified: bool = False) -> dict:
    rm = RequestManager(timeout=timeout, max_retries=0, delay=1.0)
    try:
        old = wayback.get_snapshot(url, from_ts, timeout)
        if to_ts:
            new_snap = wayback.get_snapshot(url, to_ts, timeout)
            new_text = _text_of(new_snap["text"], new_snap["content_type"])
            new_label = f"snapshot {new_snap['timestamp']}"
        else:
            live = rm.get(url)
            if not live.ok:
                raise ValueError(f"live fetch failed: {live.error or live.status}")
            new_text = _text_of(live.text, live.content_type())
            new_label = "live page"
    finally:
        rm.close()
    result = diff_versions(_text_of(old["text"], old["content_type"]),
                           new_text, unified=unified)
    return {
        "url": url,
        "old_snapshot": old["snapshot_url"],
        "old_timestamp": old["timestamp"],
        "compared_to": new_label,
        **result,
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", help="page URL to compare")
    parser.add_argument("--from", dest="from_ts", default="",
                        help="preferred old snapshot date (default: earliest)")
    parser.add_argument("--to", dest="to_ts", default="",
                        help="compare two snapshots (default: snapshot vs live)")
    parser.add_argument("--format", choices=["summary", "unified"],
                        default="summary")
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    try:
        results = compare(args.url, from_ts=args.from_ts, to_ts=args.to_ts,
                          timeout=args.timeout,
                          unified=args.format == "unified")
    except ValueError as exc:
        fail(str(exc))
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({k: results[k] for k in
                             ("url", "old_timestamp", "compared_to", "changed",
                              "lines_added", "lines_removed", "similarity")}))
        if results.get("unified_diff"):
            print()
            print("\n".join(results["unified_diff"][:MAX_DIFF_LINES]))
            if results.get("diff_truncated"):
                note("diff truncated — use --json for the full record")
        elif not results["changed"]:
            note("no textual changes detected")
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "wayback-diff", args.url, results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "wayback-diff",
        parents=[common_flags()],
        help="diff a historical Wayback snapshot against the current page",
        description="Wayback diff analyzer — historical vs current content, "
                    "unified diff + line counts.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="wayback-diff", parents=[common_flags()],
        description="Wayback diff analyzer (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
