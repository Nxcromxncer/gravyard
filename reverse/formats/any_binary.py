#!/usr/bin/env python3
"""Shared opener for reverse tools that accept either PE or ELF input.

``open_binary(path)`` sniffs the magic and returns (kind, parsed object)
where kind is "pe" or "elf" and the object is the matching parser from
this package. Tools that work on both formats use this; format-specific
tools (pe, elf) import their parser directly.
"""
from __future__ import annotations

from pathlib import Path

from reverse.formats.binary_identifier import identify_bytes


def open_binary(path: str | Path):
    """Return (kind, PE|ELF) — raises ValueError for non-executables."""
    path = Path(path)
    data = path.read_bytes()
    kind = identify_bytes(data[:64])["family"]
    if kind == "pe":
        from reverse.formats.pe_parser import PE
        return "pe", PE(data)
    if kind == "elf":
        from reverse.formats.elf_parser import ELF
        return "elf", ELF(data)
    raise ValueError(f"not a PE/ELF binary (looks like: {kind}); "
                     f"try `gravyard reverse identify` first")


def is_elf(binary) -> bool:
    return hasattr(binary, "e_shoff")


def sections_with_entropy(binary) -> list[dict]:
    """Section rows common to the `sections` and `entropy` tools."""
    from reverse.formats.pe_parser import shannon
    rows = []
    if is_elf(binary):
        for section in binary.sections:
            if not section["name"]:
                continue
            data = binary.section_data(section)
            rows.append({
                "name": section["name"], "type": section["type"],
                "size": section["size"],
                "addr": f"0x{section['addr']:x}",
                "offset": section["offset"],
                "entropy": round(shannon(data), 3) if section["size"] else 0.0,
                "flags": f"0x{section['flags']:x}",
            })
    else:
        for section in binary.sections:
            rows.append({
                "name": section["name"], "type": "section",
                "size": section["raw_size"] or section["virtual_size"],
                "addr": f"0x{section['virtual_address']:x}",
                "offset": section["raw_ptr"],
                "entropy": section["entropy"],
                "flags": f"0x{section['flags']:x}",
            })
    return rows
