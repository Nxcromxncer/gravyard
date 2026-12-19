#!/usr/bin/env python3
"""Capstone disassembly wrapper — the shared disassembly core.

Resolves the code region (.text) and architecture from the binary's own
metadata (PE machine field / ELF e_machine), disassembles with Capstone
when installed, and degrades to a clean "install capstone" error otherwise
(byte-patching work then happens in your disassembler of choice).

Other reverse tools (functions, opcodes, cfg, graph) import
``disassemble_region`` from here — one place owns the engine choice.

Examples:
    gravyard reverse disassemble ./program
    gravyard reverse disassemble ./program --start 0x1000 --length 200
    gravyard reverse disassemble ./crackme --search "cmp.*eax"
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
from core.output import fail, note, render_rows, success

from reverse.formats.any_binary import is_elf, open_binary


def require_capstone():
    try:
        import capstone  # optional extra: pip install capstone
    except ModuleNotFoundError:
        fail("disassembly needs capstone: pip install capstone "
             "(or pip install -e '.[reverse]')")
    return capstone


def code_region(binary, kind: str) -> tuple[int, int, int]:
    """(file_offset, size, virtual_address) of the main code region."""
    if kind == "elf" and is_elf(binary):
        for name in (".text", ".init", ".plt"):
            section = binary.section_by_name(name)
            if section and section["size"]:
                return section["offset"], section["size"], section["addr"]
        text = binary.sections[1] if len(binary.sections) > 1 else None
        if text:
            return text["offset"], text["size"], text["addr"]
        return 0, min(len(binary.data), 4096), binary.e_entry
    for section in binary.sections:
        if "code" in section["traits"] or \
                section["name"].lower() in (".text", "code", "txt"):
            return (section["raw_ptr"], section["raw_size"],
                    section["virtual_address"])
    entry_offset = binary.rva_to_offset(binary.entry_rva) or 0
    return entry_offset, min(len(binary.data) - entry_offset, 4096), \
        binary.entry_rva


def arch_mode(binary, kind: str, arch: str | None):
    """Map binary metadata → (capstone arch, capstone mode, label)."""
    capstone = require_capstone()
    if kind == "elf":
        machine = binary.e_machine
    else:
        machine = binary.machine
    table = {
        62: ("x86-64", capstone.CS_ARCH_X86, capstone.CS_MODE_64),
        3: ("x86", capstone.CS_ARCH_X86, capstone.CS_MODE_32),
        0x14C: ("x86", capstone.CS_ARCH_X86, capstone.CS_MODE_32),
        0x8664: ("x86-64", capstone.CS_ARCH_X86, capstone.CS_MODE_64),
        40: ("arm", capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
        183: ("arm64", capstone.CS_ARCH_ARM64, 0),
        0xAA64: ("arm64", capstone.CS_ARCH_ARM64, 0),
        8: ("mips", capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS32),
        20: ("ppc", capstone.CS_ARCH_PPC, 0),
    }
    if arch:
        wanted = {
            "x86": (capstone.CS_ARCH_X86, capstone.CS_MODE_32, "x86"),
            "x86-64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64, "x86-64"),
            "arm": (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM, "arm"),
            "arm64": (capstone.CS_ARCH_ARM64, 0, "arm64"),
        }.get(arch)
        if not wanted:
            fail(f"unsupported --arch {arch}")
        return wanted[0], wanted[1], wanted[2]
    entry = table.get(machine)
    if not entry:
        fail(f"unknown machine id {machine} — pass --arch explicitly")
    return entry[1], entry[2], entry[0]


def disassemble_region(data: bytes, offset: int, size: int, base: int,
                       arch, mode) -> list[dict]:
    """Linear disassembly → [{addr, offset, bytes, mnemonic, op_str}]."""
    capstone = require_capstone()
    engine = capstone.Cs(arch, mode)
    engine.detail = False
    blob = data[offset:offset + size]
    rows = []
    for instruction in engine.disasm(blob, base):
        rows.append({
            "addr": f"0x{instruction.address:x}",
            "offset": offset + (instruction.address - base),
            "bytes": instruction.bytes.hex(),
            "mnemonic": instruction.mnemonic,
            "operands": instruction.op_str,
        })
    return rows


def resolve_target(path: str, start: str | None, length: int | None):
    """Open the binary and compute (data, offset, size, base, kind)."""
    try:
        kind, binary = open_binary(path)
    except (ValueError, OSError) as exc:
        fail(str(exc))
    data = Path(path).read_bytes()
    code_offset, code_size, base = code_region(binary, kind)
    offset = int(start, 0) if start else code_offset
    if start and start.startswith("0x") and int(start, 0) >= base:
        # treat as virtual address
        offset = code_offset + (int(start, 0) - base)
    offset = max(0, min(offset, len(data) - 1))
    size = length or max(0, min(code_size, len(data) - offset))
    return data, offset, size, base, kind, binary


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="PE or ELF file")
    parser.add_argument("--start", help="file offset or virtual address (0x..)")
    parser.add_argument("--length", type=int, help="bytes to disassemble")
    parser.add_argument("--arch", choices=["x86", "x86-64", "arm", "arm64"],
                        help="override the detected architecture")
    parser.add_argument("--search", metavar="REGEX",
                        help="keep only instructions matching (over "
                             "'mnemonic operands')")
    parser.add_argument("--limit", type=int, default=200)


def run(args: argparse.Namespace) -> int:
    data, offset, size, base, kind, binary = resolve_target(
        args.file, args.start, args.length)
    arch, mode, label = arch_mode(binary, kind, args.arch)
    rows = disassemble_region(data, offset, size, base, arch, mode)
    if args.search:
        try:
            pattern = re.compile(args.search)
        except re.error as exc:
            fail(f"bad --search regex: {exc}")
        rows = [r for r in rows
                if pattern.search(f"{r['mnemonic']} {r['operands']}")]
    truncated = len(rows) > args.limit
    shown = rows[:args.limit]
    if args.json:
        print(json.dumps({"file": args.file, "arch": label, "base": f"0x{base:x}",
                          "offset": offset, "count": len(rows),
                          "truncated": truncated, "instructions": shown},
                         indent=2))
    else:
        note(f"{label} @ base 0x{base:x}, {len(rows)} instruction(s)"
             + (" (showing {})".format(args.limit) if truncated else ""))
        print(render_rows(shown, columns=["addr", "bytes", "mnemonic",
                                          "operands"]))
    success(f"{len(rows)} instruction(s) disassembled")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "disassemble",
        parents=[common_flags()],
        help="disassemble machine code (capstone) with regex search",
        description="Disassembly helper — auto arch/region from PE/ELF "
                    "metadata, optional instruction-pattern search.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="disassemble", parents=[common_flags()],
        description="Capstone disassembly wrapper (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
