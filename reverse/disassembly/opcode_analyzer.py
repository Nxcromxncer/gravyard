#!/usr/bin/env python3
"""Opcode frequency analyzer — instruction distribution of the code region.

With capstone: mnemonic histogram, top mnemonic bigrams and a packer/shellcode
smell check (unusual instruction density, privileged instructions).
Without capstone: byte-value histogram with a small common-x86-opcode map
(clearly labeled approximate).

Examples:
    gravyard reverse opcodes ./program
    gravyard reverse opcodes ./program --top 25 --json
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success

from reverse.disassembly.capstone_wrapper import (
    arch_mode, disassemble_region, require_capstone, resolve_target,
)

# single-byte x86 opcodes worth naming in the no-capstone fallback
COMMON_X86 = {
    0x50: "push eax", 0x51: "push ecx", 0x52: "push edx", 0x53: "push ebx",
    0x55: "push ebp", 0x56: "push esi", 0x57: "push edi",
    0x58: "pop eax", 0x5D: "pop ebp",
    0x90: "nop", 0xC3: "ret", 0xC9: "leave",
    0xCC: "int3", 0x90_00: "nop",
    0xE8: "call rel", 0xE9: "jmp rel", 0xEB: "jmp short",
    0x85: "test r/m,r", 0x39: "cmp r/m,r", 0x3B: "cmp r,r/m",
    0x88: "mov r/m,r8", 0x89: "mov r/m,r", 0x8B: "mov r,r/m",
    0x83: "grp1 imm8", 0x81: "grp1 imm32", 0x31: "xor r/m,r",
    0x01: "add r/m,r", 0x29: "sub r/m,r",
    0x0F: "two-byte esc", 0xFF: "grp5 (inc/call/jmp/push)",
    0x64: "fs prefix", 0x65: "gs prefix", 0x66: "operand prefix",
}
PRIVILEGED = {"in", "out", "cli", "sti", "hlt", "lidt", "lgdt", "ltr",
              "mov cr", "mov dr", "rdmsr", "wrmsr", "invd", "wbinvd"}


def analyze_capstone(path: str) -> dict:
    data, offset, size, base, kind, binary = resolve_target(path, None, None)
    arch, mode, label = arch_mode(binary, kind, None)
    rows = disassemble_region(data, offset, size, base, arch, mode)
    mnemonics = Counter(r["mnemonic"] for r in rows)
    bigrams = Counter(
        f"{rows[i]['mnemonic']} ; {rows[i + 1]['mnemonic']}"
        for i in range(len(rows) - 1))
    privileged = sum(count for name, count in mnemonics.items()
                     if any(name.startswith(p) for p in PRIVILEGED))
    return {
        "file": path, "engine": "capstone", "arch": label,
        "instructions": len(rows), "unique_mnemonics": len(mnemonics),
        "mnemonics": [{"opcode": name, "count": count,
                       "percent": round(count * 100 / max(1, len(rows)), 2)}
                      for name, count in mnemonics.most_common()],
        "bigrams": [{"sequence": name, "count": count}
                    for name, count in bigrams.most_common(10)],
        "privileged_instructions": privileged,
        "ret_ratio": round(mnemonics.get("ret", 0) / max(1, len(rows)), 4),
    }


def analyze_bytes(path: str) -> dict:
    data = Path(path).read_bytes()
    histogram = Counter(data)
    named = [{"byte": f"0x{value:02x}",
              "approx_opcode": COMMON_X86.get(value, ""),
              "count": count,
              "percent": round(count * 100 / max(1, len(data)), 2)}
             for value, count in histogram.most_common(20)]
    return {
        "file": path, "engine": "byte-histogram (approximate)",
        "instructions": None, "unique_mnemonics": len(histogram),
        "byte_histogram": named,
        "note": "install capstone for real mnemonic frequencies",
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="PE or ELF file")
    parser.add_argument("--top", type=int, default=20)


def run(args: argparse.Namespace) -> int:
    try:
        try:
            results = analyze_capstone(args.file)
        except SystemExit:
            raise
        except Exception:
            results = analyze_bytes(args.file)
    except OSError as exc:
        fail(str(exc))
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({k: results[k] for k in
                             ("file", "engine", "instructions",
                              "unique_mnemonics", "privileged_instructions",
                              "ret_ratio") if k in results}))
        rows = results.get("mnemonics") or results.get("byte_histogram") or []
        if rows:
            print()
            columns = list(rows[0].keys())
            print(render_rows(rows[:args.top], columns=columns))
        if results.get("privileged_instructions"):
            note("privileged instructions present — kernel/ring-0 style code "
                 "or anti-analysis tricks")
    success(f"engine: {results['engine']}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "opcodes",
        parents=[common_flags()],
        help="instruction/opcode frequency distribution of the code region",
        description="Opcode frequency analyzer — mnemonic histogram, bigrams, "
                    "privileged-instruction and ret-ratio smell checks.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="opcodes", parents=[common_flags()],
        description="Opcode frequency analyzer (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
