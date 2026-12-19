#!/usr/bin/env python3
"""Section analyzer — section tables with sizes, flags and entropy.

Static triage view of where a binary's code and data live and how random
each region is (packed/encrypted sections read near 8.0, normal code
~5.5-6.5, .bss has no file content).

Examples:
    gravyard reverse sections ./program
    gravyard reverse sections ./program --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success, warn

from reverse.formats.any_binary import open_binary, sections_with_entropy


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="PE or ELF file")


def run(args: argparse.Namespace) -> int:
    try:
        kind, binary = open_binary(args.file)
    except (ValueError, OSError) as exc:
        fail(str(exc))
    rows = sections_with_entropy(binary)
    high = [r for r in rows if r["entropy"] >= 7.2 and r["size"]]
    record = {
        "file": args.file, "kind": kind,
        "section_count": len(rows),
        "high_entropy_sections": [r["name"] for r in high],
        "sections": rows,
    }
    if args.json:
        print(json.dumps(record, indent=2, default=str))
    else:
        print(render_record({"file": args.file, "kind": kind,
                             "section_count": len(rows)}))
        print()
        print(render_rows(rows, columns=["name", "type", "size", "addr",
                                         "entropy", "flags"]))
        if high:
            warn(f"high entropy (>=7.2): {', '.join(r['name'] for r in high)} "
                 f"— packed/encrypted? run `gravyard reverse packer`")
    success(f"{len(rows)} section(s)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "sections",
        parents=[common_flags()],
        help="section tables with sizes, flags and entropy",
        description="Section analyzer — PE/ELF section table with per-section "
                    "Shannon entropy.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sections", parents=[common_flags()],
        description="Section analyzer (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
