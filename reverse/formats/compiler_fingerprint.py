#!/usr/bin/env python3
"""Compiler fingerprinter — estimate the toolchain that built a binary.

Evidence used (static, public formats):
- PE: the Rich header (exact MSVC tool IDs), linker version fields,
  section-name conventions, .NET marker
- ELF: .comment strings (GCC/clang versions), .note.ABI-tag, .go.buildinfo,
  .rustc sections, section layout
- Both: characteristic runtime library imports/strings

Estimates are labeled as such — this is a heuristic, not ground truth.

Examples:
    gravyard reverse compiler ./program
    gravyard reverse compiler ./program --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, success

from reverse.formats.any_binary import is_elf, open_binary


def fingerprint_pe(binary) -> dict:
    evidence, guesses = [], []
    rich = binary.rich_header()
    if rich:
        evidence.append(f"Rich header present (key {rich['key']}, "
                        f"{len(rich['tool_ids'])} tool ids)")
        guesses.append("MSVC toolchain (Rich header is MSVC-specific)")
        for tool_id, count in list(rich["tool_ids"].items())[:8]:
            evidence.append(f"tool id {tool_id} x{count}")
    linker = f"{binary.linker_major}.{binary.linker_minor}"
    evidence.append(f"linker version field: {linker}")
    if binary.linker_major >= 14:
        guesses.append(f"MSVC link.exe ~{14 + (binary.linker_minor and 0)} family "
                       f"(linker {linker})")
    names = {s["name"] for s in binary.sections}
    if any(n.startswith(".rdata") for n in names) and any(n == ".idata" for n in names):
        evidence.append("section layout .rdata+.idata (classic MSVC)")
    if ".textbss" in names:
        evidence.append(".textbss present (incremental linking / debug build)")
    if binary.dir_rva("CLR (.NET)"):
        evidence.append("CLR data directory present")
        guesses.append(".NET assembly (C#/VB.NET, any compiler)")
    return {"kind": "pe", "guesses": guesses, "evidence": evidence}


def fingerprint_elf(binary) -> dict:
    evidence, guesses = [], []
    comment = binary.compiler_comment()
    if comment:
        evidence.append(f".comment: {comment}")
        lowered = comment.lower()
        if "gcc" in lowered:
            guesses.append("GCC toolchain")
        if "clang" in lowered:
            guesses.append("clang/LLVM toolchain")
    section_names = {s["name"] for s in binary.sections}
    if ".go.buildinfo" in section_names or any(".gopclntab" in n for n in section_names):
        evidence.append("Go build sections present")
        guesses.append("Go (gc compiler)")
    if ".rustc" in section_names or ".rodata.rust" in " ".join(section_names):
        evidence.append("Rust metadata sections present")
        guesses.append("Rust (rustc)")
    if ".note.ABI-tag" in section_names:
        evidence.append(".note.ABI-tag present (GNU toolchain)")
    if ".gnu.hash" in section_names:
        evidence.append(".gnu.hash present (GNU ld/lld)")
    if not guesses:
        guesses.append("unknown — recompile markers absent (stripped?)")
    return {"kind": "elf", "guesses": guesses, "evidence": evidence}


def fingerprint(path: str) -> dict:
    kind, binary = open_binary(path)
    result = fingerprint_elf(binary) if is_elf(binary) \
        else fingerprint_pe(binary)
    result["file"] = path
    return result


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="PE or ELF file")


def run(args: argparse.Namespace) -> int:
    try:
        record = fingerprint(args.file)
    except (ValueError, OSError) as exc:
        fail(str(exc))
    if args.json:
        print(json.dumps(record, indent=2, default=str))
    else:
        print(render_record({"file": record["file"], "kind": record["kind"],
                             "guesses": ", ".join(record["guesses"])}))
        for evidence in record["evidence"]:
            note(evidence)
    success(f"toolchain estimate: {' / '.join(record['guesses'])}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "compiler",
        parents=[common_flags()],
        help="estimate compiler/toolchain (Rich header, .comment, sections)",
        description="Compiler fingerprinter — heuristic toolchain attribution "
                    "from public format markers.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="compiler", parents=[common_flags()],
        description="Compiler fingerprinter (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
