#!/usr/bin/env python3
"""DEX analyzer — classes, methods and strings inside an APK (or .dex).

Uses the stdlib DEX parser (no androguard): class list with method counts,
package distribution, and a string search mode for triage (--grep regex
over every string constant — URLs, keys, debug leftovers).

Examples:
    gravyard reverse dex ./app.apk
    gravyard reverse dex ./app.apk --grep "api[_-]?key" --json
    gravyard reverse dex ./classes.dex --strings --limit 50
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import zipfile
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success

from reverse.android.dex_parser import DEX, DEXFormatError


def load_dex_from_apk(apk_path: Path) -> list[tuple[str, DEX]]:
    out = []
    with zipfile.ZipFile(apk_path) as bundle:
        for name in sorted(bundle.namelist()):
            if name == "classes.dex" or \
                    (name.startswith("classes") and name.endswith(".dex")):
                out.append((name, DEX(bundle.read(name))))
    if not out:
        raise DEXFormatError("no classes*.dex in the archive")
    return out


def load(path: Path) -> list[tuple[str, DEX]]:
    if zipfile.is_zipfile(path):
        return load_dex_from_apk(path)
    return [("classes.dex", DEX(path.read_bytes()))]


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="APK or .dex file")
    parser.add_argument("--grep", metavar="REGEX",
                        help="search string constants (regex)")
    parser.add_argument("--strings", action="store_true",
                        help="list string constants instead of classes")
    parser.add_argument("--limit", type=int, default=40)


def run(args: argparse.Namespace) -> int:
    path = Path(args.file)
    if not path.is_file():
        fail(f"no such file: {path}")
    try:
        dex_files = load(path)
    except (DEXFormatError, zipfile.BadZipFile, OSError) as exc:
        fail(f"cannot read dex: {exc}")
    results = {"file": args.file, "dex_files": []}
    for name, dex in dex_files:
        summary = dex.summary()
        summary["name"] = name
        results["dex_files"].append(summary)
    combined_strings: list[str] = []
    for _name, dex in dex_files:
        combined_strings.extend(dex.strings())
    if args.grep:
        try:
            pattern = re.compile(args.grep)
        except re.error as exc:
            fail(f"bad --grep regex: {exc}")
        matches = [s for s in combined_strings if pattern.search(s)]
        results["grep"] = {"pattern": args.grep, "count": len(matches),
                           "matches": matches[:500]}
    if args.strings:
        results["strings"] = {"count": len(combined_strings),
                              "sample": combined_strings[:2000]}
    if args.json:
        print(json.dumps(results, indent=2, default=str))
        return 0
    for summary in results["dex_files"]:
        print(render_record(summary))
        print()
    if args.grep:
        grep = results["grep"]
        print(render_record({"grep": grep["pattern"],
                             "matches": grep["count"]}))
        if grep["matches"]:
            print()
            print(render_rows([{"string": s[:200]}
                               for s in grep["matches"][:args.limit]]))
            if grep["count"] > args.limit:
                note(f"... {grep['count'] - args.limit} more — use --json")
    elif not args.strings:
        for _name, dex in dex_files:
            classes = dex.classes()
            rows = [{"class": c["name"],
                     "methods": len(c["methods"]),
                     "flags": c["access_flags"]} for c in classes]
            print(render_rows(rows[:args.limit]))
            if len(rows) > args.limit:
                note(f"... {len(rows) - args.limit} more classes — use --json")
    success(f"{sum(s['classes'] for s in results['dex_files'])} class(es) "
            f"in {len(dex_files)} dex file(s)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "dex",
        parents=[common_flags()],
        help="inspect DEX classes/methods/strings (stdlib parser)",
        description="Android DEX analyzer — class/method inventories and "
                    "regex search over string constants.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dex", parents=[common_flags()],
        description="Android DEX analyzer (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
