#!/usr/bin/env python3
"""Website change monitor — hash-based change detection between runs.

Maintains a JSON baseline (per-URL sha256 + text hash + ETag/Last-Modified)
under the result store. Each run compares the fetched page with the baseline:

- first run for a URL: records the baseline
- changed: line-level text diff summary, new hash stored
- unchanged: nothing but a receipt

Cron-friendly: exit code 0 always (a "changed" result is data, not an
error); use --exit-changed to flip that for pipelines.

Examples:
    gravyard crawler change-monitor https://in-scope.example/status
    gravyard crawler change-monitor https://in-scope.example --baseline ./state.json
    gravyard crawler change-monitor https://in-scope.example --init
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import sys
import time
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, success, warn

from crawler.core.html_extract import html_to_text, is_html_content_type
from crawler.core.request_manager import RequestManager
from crawler.core.storage import ResultStore

DEFAULT_BASELINE = "change-monitor.json"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_baseline(path: Path) -> dict:
    if path.is_file():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            warn("baseline unreadable — starting fresh")
    return {}


def _save_baseline(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def check_url(url: str, rm: RequestManager, baseline: dict,
              *, update: bool = True, diff_limit: int = 40) -> dict:
    response = rm.get(url)
    if not response.ok:
        return {"url": url, "status": "error",
                "error": response.error or f"HTTP {response.status}"}
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    content_hash = _sha256(response.body)
    text = html_to_text(response.text) if is_html_content_type(
        response.content_type()) else response.text
    text_hash = _sha256(text.encode("utf-8"))
    previous = baseline.get(url)
    record = {
        "url": url,
        "status": "unchanged",
        "checked_at": now,
        "hash": content_hash,
        "length": len(response.body),
        "etag": response.header("etag"),
        "last_modified": response.header("last-modified"),
    }
    if previous is None:
        record["status"] = "baseline"
    elif previous.get("hash") != content_hash:
        record["status"] = "changed"
        record["previous_hash"] = previous.get("hash")
        record["previous_checked_at"] = previous.get("checked_at")
        old_text = previous.get("text") or ""
        if old_text:
            diff = list(difflib.unified_diff(old_text.splitlines(),
                                             text.splitlines(), lineterm=""))[:diff_limit]
            record["lines_added"] = sum(
                1 for l in diff if l.startswith("+") and not l.startswith("+++"))
            record["lines_removed"] = sum(
                1 for l in diff if l.startswith("-") and not l.startswith("---"))
            record["diff"] = diff
    if update and record["status"] != "error":
        baseline[url] = {
            "hash": content_hash,
            "text_hash": text_hash,
            "text": text[:100_000],
            "checked_at": now,
            "etag": record["etag"],
            "last_modified": record["last_modified"],
        }
    return record


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", help="page URL to watch")
    parser.add_argument("--baseline", help=f"state file (default: <out-dir>/{DEFAULT_BASELINE})")
    parser.add_argument("--init", action="store_true",
                        help="record the baseline without treating changes as new")
    parser.add_argument("--no-update", action="store_true",
                        help="do not refresh the baseline this run")
    parser.add_argument("--exit-changed", action="store_true",
                        help="exit code 1 when the page changed (for pipelines)")
    parser.add_argument("--delay", type=float, default=0.5)
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--allow-private", action="store_true")
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    from crawler.core.scope_manager import ScopeManager
    seed = args.url if "://" in args.url else f"https://{args.url}"
    scope = ScopeManager([seed], allow_private=args.allow_private)
    rm = RequestManager(delay=args.delay, timeout=args.timeout, scope=scope)
    baseline_path = Path(args.baseline) if args.baseline else \
        ResultStore(args.out_dir).dir_for(seed) / DEFAULT_BASELINE
    baseline = {} if args.init else _load_baseline(baseline_path)
    try:
        record = check_url(seed, rm, baseline, update=not args.no_update)
    finally:
        rm.close()
    if not args.no_update and record["status"] != "error":
        _save_baseline(baseline_path, baseline)
    results = {"baseline_file": str(baseline_path), **record}
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({k: results[k] for k in
                             ("url", "status", "checked_at", "hash", "length",
                              "lines_added", "lines_removed") if k in results}))
        if record.get("diff"):
            print()
            print("\n".join(record["diff"]))
    if record["status"] == "error":
        fail(f"fetch failed: {record.get('error')}")
    if record["status"] == "changed":
        warn(f"page changed since {record.get('previous_checked_at')}")
        if args.exit_changed:
            return 1
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "change-monitor", seed, results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "change-monitor",
        parents=[common_flags()],
        help="detect content changes on a page between runs (baseline diff)",
        description="Website change monitor — sha256 baseline + text diff; "
                    "cron-friendly with --exit-changed.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="change-monitor", parents=[common_flags()],
        description="Website change monitor (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
