#!/usr/bin/env python3
"""Debug information extractor — DWARF/PDB presence and build metadata.

Checks what debug artifacts the binary ships:
- ELF: .debug_* sections (DWARF), .symtab presence, .gnu_debuglink, build-id
- PE: debug directory entries, CodeView RSDS PDB path+GUID, COFF symbols

Debug info massively helps analysis (and leaks build paths) — this tool
says what's there and where a PDB would be looked up.

Examples:
    gravyard reverse debuginfo ./program
    gravyard reverse debuginfo ./program.exe --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, success

from reverse.formats.any_binary import is_elf, open_binary


def inspect(binary) -> dict:
    if is_elf(binary):
        debug_sections = [s for s in binary.debug_sections()]
        has_dwarf = any(s.startswith(".debug_info") or s.startswith(".debug_")
                        for s in debug_sections)
        symtab = binary.section_by_name(".symtab")
        return {
            "kind": "elf",
            "dwarf": has_dwarf,
            "dwarf_sections": [s for s in debug_sections if s.startswith(".debug")],
            "symtab": symtab is not None,
            "symbol_count": len(binary.symbols()) if symtab else 0,
            "gnu_debuglink": binary.section_by_name(".gnu_debuglink") is not None,
            "build_id": binary.build_id(),
            "comment": binary.compiler_comment(),
        }
    entries = binary.debug_entries()
    pdb = next((e.get("pdb") for e in entries if e.get("pdb")), None)
    return {
        "kind": "pe",
        "debug_directory": entries,
        "pdb_path": pdb,
        "pdb_guid": next((e.get("guid") for e in entries if e.get("guid")), None),
        "coff_symbols": binary.coff_sym_count,
        "rich_header": bool(binary.rich_header()),
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="PE or ELF file")


def run(args: argparse.Namespace) -> int:
    try:
        kind, binary = open_binary(args.file)
    except (ValueError, OSError) as exc:
        fail(str(exc))
    record = inspect(binary)
    record["file"] = args.file
    if args.json:
        print(json.dumps(record, indent=2, default=str))
    else:
        print(render_record(record))
        if record.get("pdb_path"):
            note(f"PDB referenced: {record['pdb_path']} — if you have this "
                 f"PDB, analysis quality improves dramatically")
        if record.get("dwarf"):
            note("DWARF debug info present — use pyelftools/gdb for full detail")
        if record["kind"] == "elf" and not record["symtab"] and \
                not record["dwarf"]:
            note("stripped binary without DWARF — rely on disassembly tools")
    success(f"debug info: {record['kind']}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "debuginfo",
        parents=[common_flags()],
        help="DWARF/PDB debug artifact presence and PDB paths",
        description="Debug information extractor — DWARF sections (ELF), "
                    "CodeView/PDB path+GUID (PE).",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="debuginfo", parents=[common_flags()],
        description="Debug info extractor (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
