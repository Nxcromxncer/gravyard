#!/usr/bin/env python3
"""Binary diff — byte-level, section-level and function-patch comparison.

Default: changed byte runs between two versions (common prefix/suffix
trimmed, runs grouped with context). `--sections` aligns section tables
when both files parse as PE/ELF. `--patch` goes function-level using
symbol tables (ELF) or export chunks (PE) via function_diff.

Examples:
    gravyard reverse diff program_v1 program_v2
    gravyard reverse diff old.exe new.exe --sections --patch --json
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

from reverse.diffing.function_diff import diff_functions, functions_of
from reverse.diffing.similarity import compare
from reverse.formats.any_binary import is_elf, open_binary


def byte_runs(a: bytes, b: bytes, context: int = 4,
              max_runs: int = 200) -> dict:
    """Grouped differing byte runs — pure, unit-testable."""
    if a == b:
        return {"identical": True, "runs": [], "changed_bytes": 0}
    length = min(len(a), len(b))
    start = 0
    while start < length and a[start] == b[start]:
        start += 1
    end = 0
    while end < length - start and a[len(a) - 1 - end] == b[len(b) - 1 - end]:
        end += 1
    core_a = a[start:len(a) - end]
    core_b = b[start:len(b) - end]
    runs = []
    index = 0
    while index < len(core_a) and len(runs) < max_runs:
        if core_a[index] == core_b[index]:
            index += 1
            continue
        run_start = index
        while index < len(core_a) and core_a[index] != core_b[index]:
            index += 1
        runs.append({
            "offset": start + run_start,
            "length": index - run_start,
            "old": core_a[run_start:index][:32].hex(),
            "new": core_b[run_start:index][:32].hex(),
        })
    # tail growth: one side longer than the other
    size_delta = len(b) - len(a)
    if size_delta:
        runs.append({"offset": min(len(a), len(b)), "length": abs(size_delta),
                     "old": a[-8:].hex() if size_delta > 0 else "",
                     "new": b[-8:].hex() if size_delta < 0 else "",
                     "kind": "size"})
    return {"identical": False, "runs": runs,
            "changed_bytes": sum(r["length"] for r in runs),
            "common_prefix": start, "common_suffix": end}


def section_diff(old, new) -> list[dict]:
    def rows(binary):
        if is_elf(binary):
            return {s["name"]: (s["size"], s["type"]) for s in binary.sections
                    if s["name"]}
        return {s["name"]: (s["raw_size"], ",".join(s["traits"]))
                for s in binary.sections}
    a, b = rows(old), rows(new)
    out = []
    for name in sorted(set(a) | set(b)):
        if name not in a:
            out.append({"section": name, "change": "added",
                        "old": "", "new": f"{b[name][0]} bytes"})
        elif name not in b:
            out.append({"section": name, "change": "removed",
                        "old": f"{a[name][0]} bytes", "new": ""})
        elif a[name][0] != b[name][0]:
            out.append({"section": name, "change": "resized",
                        "old": a[name][0], "new": b[name][0]})
    return out


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("old", help="original file")
    parser.add_argument("new", help="modified file")
    parser.add_argument("--sections", action="store_true",
                        help="also diff section tables (PE/ELF)")
    parser.add_argument("--patch", action="store_true",
                        help="function-level patch analysis (needs symbols)")
    parser.add_argument("--limit", type=int, default=40,
                        help="changed byte runs shown (default 40)")


def run(args: argparse.Namespace) -> int:
    try:
        a = Path(args.old).read_bytes()
        b = Path(args.new).read_bytes()
    except OSError as exc:
        fail(str(exc))
    results = {"old": args.old, "new": args.new, "size": {"old": len(a),
                                                          "new": len(b)},
               "similarity": compare(a, b)}
    results["byte_diff"] = byte_runs(a, b)
    kinds: list[tuple[str, object]] = []
    if args.sections:
        try:
            kind_a, old_binary = open_binary(args.old)
            kind_b, new_binary = open_binary(args.new)
            if kind_a == kind_b:
                results["section_diff"] = section_diff(old_binary, new_binary)
                kinds = [(kind_a, old_binary), (kind_b, new_binary)]
            else:
                note(f"cannot align sections: {kind_a} vs {kind_b}")
        except (ValueError, OSError) as exc:
            note(f"section diff skipped: {exc}")
    if args.patch:
        try:
            kind_a, old_binary = open_binary(args.old)
            kind_b, new_binary = open_binary(args.new)
            functions_a = functions_of(old_binary, kind_a)
            functions_b = functions_of(new_binary, kind_b)
            if functions_a or functions_b:
                results["patch_analysis"] = diff_functions(functions_a,
                                                           functions_b)
            else:
                note("no symbols on either side — patch analysis needs "
                     "symtab (ELF) or exports (PE)")
        except (ValueError, OSError) as exc:
            note(f"patch analysis skipped: {exc}")
    if args.json:
        print(json.dumps(results, indent=2, default=str))
        return 0
    similarity = results["similarity"]
    print(render_record({
        "old": args.old, "new": args.new,
        "sizes": f"{similarity['size_a']} -> {similarity['size_b']}",
        "ngram": similarity["ngram"], "fuzzy": similarity["fuzzy"],
        "identical": results["byte_diff"]["identical"],
    }))
    runs = results["byte_diff"]["runs"]
    if runs:
        print()
        print(render_rows(runs[:args.limit],
                          columns=["offset", "length", "old", "new"]))
        if len(runs) > args.limit:
            note(f"... {len(runs) - args.limit} more runs — use --json")
    if "section_diff" in results and results["section_diff"]:
        print()
        print(render_rows(results["section_diff"],
                          columns=["section", "change", "old", "new"]))
    patch = results.get("patch_analysis")
    if patch:
        print()
        print(render_record({"functions_compared": patch["compared"],
                             "changed": len(patch["changed"]),
                             "added": len(patch["added"]),
                             "removed": len(patch["removed"])}))
        if patch["changed"]:
            print(render_rows(patch["changed"][:30],
                              columns=["name", "old_size", "new_size",
                                       "similarity"]))
        if patch["added"]:
            note(f"added functions: {', '.join(patch['added'][:10])}")
        if patch["removed"]:
            note(f"removed functions: {', '.join(patch['removed'][:10])}")
    success(f"{results['byte_diff']['changed_bytes']} changed byte(s)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "diff",
        parents=[common_flags()],
        help="compare two binaries: bytes, sections, function patches",
        description="Binary diffing tool — changed byte runs, section table "
                    "alignment and symbol-based patch analysis.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="diff", parents=[common_flags()],
        description="Binary diffing tool (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
