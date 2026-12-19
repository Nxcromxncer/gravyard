#!/usr/bin/env python3
"""Function boundary detector — probable function starts and extents.

Two passes over the disassembly (capstone):
1. call targets: every direct call destination is a function start
2. prologue patterns: push rbp; mov rbp,rsp / endbr64 / sub rsp,N
   following padding (int3/nop runs) or a ret

Boundaries run to the next start. Stripped binaries benefit most; with
symbols, `symbols` remains the ground truth to compare against.

Examples:
    gravyard reverse functions ./program
    gravyard reverse functions ./program --json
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
from core.output import fail, note, render_record, render_rows, success

from reverse.disassembly.capstone_wrapper import (
    arch_mode, code_region, disassemble_region, resolve_target,
)

PROLOGUE_RE = re.compile(
    r"^(?:push rbp; mov rbp, rsp|endbr64|push ebp; mov ebp, esp|"
    r"sub rsp, 0x|push r1[2-5]|stmdb sp!)")


def detect_functions(path: str) -> dict:
    data, offset, size, base, kind, binary = resolve_target(path, None, None)
    arch, mode, label = arch_mode(binary, kind, None)
    rows = disassemble_region(data, offset, size, base, arch, mode)
    starts: set[int] = set()
    addresses = [int(r["addr"], 16) for r in rows]
    addr_index = {addr: index for index, addr in enumerate(addresses)}

    for index, row in enumerate(rows):
        text = f"{row['mnemonic']} {row['operands']}"
        if row["mnemonic"].startswith("call"):
            match = re.match(r"call\s+(0x[0-9a-f]+)", text)
            if match:
                target = int(match.group(1), 16)
                if target in addr_index:
                    starts.add(target)
        # prologue right after padding/end (ret, int3, nop, hlt)
        if PROLOGUE_RE.match(text.replace(",", ", ").replace(";", "; ")):
            prev = rows[index - 1]["mnemonic"] if index else ""
            if index == 0 or prev in ("ret", "int3", "nop", "hlt", "leave",
                                      "jmp", ""):
                starts.add(addresses[index])

    ordered = sorted(starts)
    functions = []
    for position, start in enumerate(ordered):
        end = ordered[position + 1] if position + 1 < len(ordered) \
            else (addresses[-1] + 16 if addresses else start + 16)
        functions.append({
            "addr": f"0x{start:x}",
            "size": max(0, end - start),
            "prologue": next((f"{r['mnemonic']} {r['operands']}"
                              for r in rows if int(r["addr"], 16) == start),
                             ""),
        })
    # symbol cross-check when available
    symbol_names = {}
    if kind == "elf":
        for symbol in binary.symbols():
            if symbol["type"] == "FUNC" and symbol["name"]:
                symbol_names[f"0x{symbol['value']:x}"] = symbol["name"]
    for function in functions:
        function["symbol"] = symbol_names.get(function["addr"], "")
    return {"file": path, "arch": label, "base": f"0x{base:x}",
            "instruction_count": len(rows), "functions": functions,
            "symbol_matches": sum(1 for f in functions if f["symbol"])}


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="PE or ELF file")
    parser.add_argument("--limit", type=int, default=60)


def run(args: argparse.Namespace) -> int:
    try:
        results = detect_functions(args.file)
    except SystemExit:
        raise
    except Exception as exc:
        fail(f"function detection failed: {exc}")
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({"file": results["file"], "arch": results["arch"],
                             "instructions": results["instruction_count"],
                             "functions": len(results["functions"]),
                             "symbol_matches": results["symbol_matches"]}))
        if results["functions"]:
            print()
            print(render_rows(results["functions"][:args.limit],
                              columns=["addr", "size", "symbol", "prologue"]))
            if len(results["functions"]) > args.limit:
                note(f"... {len(results['functions']) - args.limit} more — "
                     f"use --json")
    success(f"{len(results['functions'])} probable function(s)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "functions",
        parents=[common_flags()],
        help="probable function boundaries (call targets + prologues)",
        description="Function boundary detector — heuristic starts from "
                    "disassembly, cross-checked against symbols.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="functions", parents=[common_flags()],
        description="Function boundary detector (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
