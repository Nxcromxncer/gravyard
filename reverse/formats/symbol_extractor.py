#!/usr/bin/env python3
"""Symbol table extractor — function/object names from PE and ELF binaries.

ELF: .symtab (full, when not stripped) and .dynsym (dynamic interface).
PE: exported names from the export table.

Examples:
    gravyard reverse symbols ./program
    gravyard reverse symbols ./program --dynamic --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success

from reverse.formats.any_binary import is_elf, open_binary


def collect_symbols(binary, dynamic: bool = False) -> tuple[str, list[dict]]:
    if is_elf(binary):
        symbols = binary.symbols(dynamic=dynamic)
        rows = [{"name": s["name"], "type": s["type"],
                 "binding": s["binding"], "address": f"0x{s['value']:x}",
                 "size": s["size"]}
                for s in symbols if s["name"]]
        return ("dynsym" if dynamic else "symtab"), rows
    exports = binary.exports()
    if not exports:
        return "none", []
    rows = [{"name": e["name"], "type": "FUNC?", "binding": "GLOBAL",
             "address": f"0x{e['rva']:x}", "size": ""}
            for e in exports["names"]]
    return "export table", rows


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="PE or ELF file")
    parser.add_argument("--dynamic", action="store_true",
                        help="ELF: use .dynsym instead of .symtab")
    parser.add_argument("--limit", type=int, default=200)


def run(args: argparse.Namespace) -> int:
    try:
        kind, binary = open_binary(args.file)
    except (ValueError, OSError) as exc:
        fail(str(exc))
    source, rows = collect_symbols(binary, dynamic=args.dynamic)
    if not rows and is_elf(binary) and not args.dynamic:
        note("no .symtab — falling back to .dynsym (binary is likely stripped)")
        source, rows = collect_symbols(binary, dynamic=True)
    record = {"file": args.file, "kind": kind, "source": source,
              "count": len(rows), "symbols": rows}
    if args.json:
        print(json.dumps(record, indent=2, default=str))
    else:
        print(render_record({"file": args.file, "source": source,
                             "count": len(rows)}))
        if rows:
            print()
            print(render_rows(rows[:args.limit],
                              columns=["type", "binding", "address", "size", "name"]))
            if len(rows) > args.limit:
                note(f"... {len(rows) - args.limit} more — use --json or --limit")
        else:
            note("no symbols found (stripped and no dynamic exports)")
    success(f"{len(rows)} symbol(s) from {source}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "symbols",
        parents=[common_flags()],
        help="extract symbols/function names (ELF symtab/dynsym, PE exports)",
        description="Symbol table extractor — names, addresses, sizes and "
                    "bindings from symbol tables or PE exports.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="symbols", parents=[common_flags()],
        description="Symbol extractor (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
