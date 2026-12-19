#!/usr/bin/env python3
"""Angr analysis wrapper — symbolic execution via the angr engine.

angr is the engine; this wrapper automates the common questions:
    cfg     build the fast CFG (nodes/edges, function count)
    find    symbolic search from entry to an address (--find, --avoid)

angr is heavy: it is an optional extra, imported lazily. When missing the
tool fails with install instructions instead of half-working.

Examples:
    gravyard reverse angr cfg ./crackme
    gravyard reverse angr find ./crackme --find 0x401987 --avoid 0x401960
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

from reverse.formats.any_binary import is_elf, open_binary


def require_angr():
    try:
        import angr  # optional: pip install angr
    except ModuleNotFoundError:
        fail("angr analysis needs the angr package: pip install angr "
             "(heavy install — virtualenv recommended)")
    return angr


def build_project(path: str):
    angr = require_angr()
    try:
        return angr.Project(path, auto_load_libs=False)
    except Exception as exc:
        fail(f"angr could not load {path}: {exc}")


def entry_address(binary, kind: str) -> int:
    return binary.e_entry if kind == "elf" and is_elf(binary) \
        else binary.entry_rva + binary.image_base


def run_cfg(path: str) -> dict:
    angr = require_angr()
    project = build_project(path)
    cfg = project.analyses.CFGFast(normalize=True)
    functions = list(cfg.functions.values())
    named = [f for f in functions if f.name and not f.name.startswith("sub_")]
    return {
        "file": path, "action": "cfg",
        "blocks": len(cfg.graph.nodes),
        "edges": len(cfg.graph.edges),
        "functions": len(functions),
        "named_functions": len(named),
        "sample": sorted(f.name for f in named)[:40],
    }


def run_find(path: str, find: int, avoid: int | None) -> dict:
    angr = require_angr()
    project = build_project(path)
    state = project.factory.entry_state()
    exploration = project.factory.simgr(state)
    exploration.use_technique(angr.exploration_techniques.DFS())
    found = exploration.explore(find=find, avoid=[avoid] if avoid else None)
    results = {"file": path, "action": "find", "find": hex(find),
               "avoid": hex(avoid) if avoid else None,
               "found": len(found.found), "deadended": len(found.deadended),
               "avoided": len(found.avoid)}
    if found.found:
        solution = found.found[0]
        stdin = solution.posix.dumps(0)
        argv = solution.posix.dumps(1)
        results["stdin_input"] = stdin[:128].decode("utf-8", "replace")
        results["stdout_output"] = argv[:512].decode("utf-8", "replace")
    return results


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("action", choices=["cfg", "find"],
                        help="cfg: function graph | find: search for a path")
    parser.add_argument("file", help="PE or ELF file")
    parser.add_argument("--find", help="target address (0x..)")
    parser.add_argument("--avoid", help="avoid address (0x..)")


def run(args: argparse.Namespace) -> int:
    if args.action == "find" and not args.find:
        fail("find needs --find 0xADDRESS")
    try:
        results = run_cfg(args.file) if args.action == "cfg" else \
            run_find(args.file, int(args.find, 0),
                     int(args.avoid, 0) if args.avoid else None)
    except SystemExit:
        raise
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        if args.action == "cfg":
            print(render_record({k: results[k] for k in
                                 ("file", "blocks", "edges", "functions",
                                  "named_functions")}))
            if results["sample"]:
                print(render_rows([{"function": name}
                                   for name in results["sample"][:30]]))
        else:
            print(render_record(results))
            if results["found"]:
                success(f"reached {results['find']} with stdin: "
                        f"{results['stdin_input']!r}")
            else:
                warn("no path found — target may be unreachable or need "
                     "constraints (hooks) for library calls")
    success(f"angr {args.action} complete")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "angr",
        parents=[common_flags()],
        help="symbolic execution / CFG via the angr engine (optional dep)",
        description="Angr wrapper — automated CFGFast and entry→find "
                    "symbolic search with stdin recovery.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="angr", parents=[common_flags()],
        description="Angr analysis wrapper (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
