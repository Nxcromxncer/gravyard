#!/usr/bin/env python3
"""APK resource extractor — pull assets, raw resources and configs out.

Lists the APK's ZIP structure grouped by area (assets/, res/, raw,
lib/, META-INF/, dex) and extracts selected groups with --assets/--out.
Binary AXML files (manifest, layouts) are flagged so you know which ones
`manifest --xml` / aapt can decode.

Static extraction only — pulled files are data, not code to run.

Examples:
    gravyard reverse apkres ./app.apk
    gravyard reverse apkres ./app.apk --assets --out ./assets_out/
"""
from __future__ import annotations

import argparse
import json
import sys
import zipfile
from collections import Counter
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success

GROUPS = {
    "assets/": "assets", "res/": "res", "lib/": "native libs",
    "META-INF/": "signing", "classes": "dex", "resources.arsc": "resources",
    "AndroidManifest.xml": "manifest", "r/": "obfuscated res",
}


def group_of(name: str) -> str:
    lowered = name.lower()
    for prefix, group in GROUPS.items():
        if lowered.startswith(prefix.lower()):
            return group
    return "other"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="APK file")
    parser.add_argument("--assets", action="store_true",
                        help="extract assets/ + res/raw/ files")
    parser.add_argument("--out", metavar="DIR",
                        help="extraction directory (with --assets)")


def run(args: argparse.Namespace) -> int:
    path = Path(args.file)
    if not zipfile.is_zipfile(path):
        fail(f"not a valid APK/zip: {path}")
    try:
        bundle = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        fail(f"corrupt zip: {exc}")
    with bundle:
        names = bundle.namelist()
        groups = Counter(group_of(name) for name in names)
        total_uncompressed = sum(info.file_size for info in bundle.infolist())
        results = {
            "file": args.file,
            "entries": len(names),
            "uncompressed_bytes": total_uncompressed,
            "groups": dict(sorted(groups.items(), key=lambda kv: -kv[1])),
            "files": [{"name": name, "size": bundle.getinfo(name).file_size,
                       "compressed": bundle.getinfo(name).compress_size,
                       "group": group_of(name)} for name in names[:2000]],
        }
        if args.assets:
            if not args.out:
                fail("--assets needs --out DIR")
            out_dir = Path(args.out)
            extracted = 0
            for name in names:
                group = group_of(name)
                if group not in ("assets", "res") or name.endswith("/"):
                    continue
                target = out_dir / name
                if not str(target.resolve()).startswith(
                        str(out_dir.resolve())):
                    note(f"skipping suspicious path: {name}")  # zip-slip guard
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(bundle.read(name))
                extracted += 1
            results["extracted"] = extracted
            results["extracted_to"] = str(out_dir)
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({k: results[k] for k in (
            "file", "entries", "uncompressed_bytes", "groups")}))
        print()
        print(render_rows(results["files"][:60],
                          columns=["group", "size", "name"]))
        if len(results["files"]) > 60:
            note(f"... {len(results['files']) - 60} more — use --json")
        axml = [f["name"] for f in results["files"]
                if f["name"].endswith(".xml") and
                f["group"] in ("manifest", "res")]
        if axml:
            note(f"{len(axml)} binary-XML file(s) — decode with "
                 f"`gravyard reverse manifest <apk> --xml` or aapt")
        if results.get("extracted"):
            note(f"extracted {results['extracted']} file(s) to "
                 f"{results['extracted_to']} — scan before opening")
    success(f"{results['entries']} entries")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "apkres",
        parents=[common_flags()],
        help="list/extract APK resources: assets, res, lib, signing",
        description="APK resource extractor — grouped ZIP inventory with "
                    "assets extraction and binary-XML flagging.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="apkres", parents=[common_flags()],
        description="APK resource extractor (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
