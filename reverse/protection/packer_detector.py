#!/usr/bin/env python3
"""Packer/crypter detector — signatures + heuristics, optional YARA.

Layered detection (all static):
1. section-name signatures (UPX0/UPX1, .aspack, .themida, .vmp, ...)
2. magic strings anywhere in the file (UPX!, PECompact2, MPRESS, ...)
3. heuristics: near-empty imports + writable+executable high-entropy
   section + entry point outside .text

With yara-python installed and --rules given, also runs your own YARA
rule set — gravyard ships no YARA rules of its own.

Examples:
    gravyard reverse packer ./sample.exe
    gravyard reverse packer ./sample.exe --rules mypackers.yar --json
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

SECTION_SIGNATURES = {
    "UPX0": "UPX", "UPX1": "UPX", "UPX2": "UPX",
    ".aspack": "ASPack", ".adata": "ASPack",
    ".nsp0": "NsPack", ".nsp1": "NsPack", ".nsp2": "NsPack",
    ".themida": "Themida", ".taz": "Themida",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect",
    "petite": "Petite",
    "pec1": "PECompact", "pec2": "PECompact", "PEC2": "PECompact",
    "MPRESS1": "MPRESS", "MPRESS2": "MPRESS",
    ".lz": "LZ (packed)",
    ".ndata": "Nullsoft Installer (NSIS)",
    ".textbss": "(incremental link, not a packer)",
    "sec0": "Armadore/obsfuscated-section convention",
    ".packed": "generic packed marker",
}
MAGIC_SIGNATURES = (
    (b"UPX!", "UPX"),
    (b"$Info: This file is packed with the UPX", "UPX"),
    (b"PEC2", "PECompact 2"),
    (b"MPRESS", "MPRESS"),
    (b"Themida", "Themida"),
    (b"VMProtect begin", "VMProtect"),
    (b"ASPack", "ASPack"),
    (b"NsPack", "NsPack"),
    (b"Petite", "Petite"),
    (b"FSG!", "FSG"),
    (b"MEW", "MEW packer"),
    (b".SVKp", "SVKPC"),
)
HIGH_ENTROPY = 7.2


def detect(binary, data: bytes) -> dict:
    """Signatures + heuristics over a parsed binary — pure, testable."""
    hits: list[dict] = []
    section_names = [s["name"] for s in binary.sections]
    for name in section_names:
        if name in SECTION_SIGNATURES:
            hits.append({"indicator": f"section {name}",
                         "packer": SECTION_SIGNATURES[name],
                         "confidence": "high"})
    for magic, packer in MAGIC_SIGNATURES:
        if magic in data:
            hits.append({"indicator": f"magic {magic!r}",
                         "packer": packer, "confidence": "high"})

    heuristics = []
    if is_elf(binary):
        imports = [s["name"] for s in binary.imports()]
        import_count = len(imports)
        entry_section = binary.section_of_address(binary.e_entry)
        wx_sections = []
        entropies = []
        for section in binary.sections:
            blob = binary.section_data(section)
            if not blob:
                continue
            from reverse.formats.pe_parser import shannon
            entropy = shannon(blob)
            if entropy >= HIGH_ENTROPY and section["size"] > 1024:
                entropies.append(section["name"])
            if (section["flags"] & 0x2 and section["flags"] & 0x1):
                wx_sections.append(section["name"])
        stripped = binary.section_by_name(".symtab") is None
        packer_names = any("upx" in n.lower() for n in section_names)
    else:
        import_count = sum(len(d["functions"]) for d in binary.imports())
        entry_offset = binary.rva_to_offset(binary.entry_rva)
        entry_section = None
        for section in binary.sections:
            if entry_offset is not None and \
                    section["raw_ptr"] <= entry_offset < \
                    section["raw_ptr"] + section["raw_size"]:
                entry_section = section["name"]
        wx_sections = [s["name"] for s in binary.sections if s["writable_exec"]]
        entropies = [s["name"] for s in binary.sections
                     if s["entropy"] >= HIGH_ENTROPY and s["raw_size"] > 1024]
        stripped = False
        packer_names = any(n.lower().startswith(("upx", "vmp", "themida"))
                           for n in section_names)

    if import_count <= 4 and not stripped and section_names:
        heuristics.append(f"very few imports ({import_count}) — common in "
                          f"packed or static binaries")
    if wx_sections:
        heuristics.append(f"writable+executable section(s): "
                          f"{', '.join(wx_sections)}")
    if entropies:
        heuristics.append(f"high-entropy section(s): {', '.join(entropies)}")
    if not is_elf(binary) and entry_section and entry_section not in \
            (".text", ".code") and not packer_names:
        heuristics.append(f"entry point in unusual section {entry_section}")

    verdict = "packed" if hits else (
        "likely packed/protected" if len(heuristics) >= 2 else
        ("possibly protected" if heuristics else "no packer indicators"))
    return {"verdict": verdict, "signatures": hits,
            "heuristics": heuristics, "import_count": import_count,
            "entry_section": entry_section,
            "high_entropy_sections": entropies,
            "writable_exec": wx_sections}


def yara_scan(path: Path, rules_path: Path) -> list[dict]:
    try:
        import yara  # yara-python, optional
    except ModuleNotFoundError:
        fail("yara_scan needs yara-python: pip install yara-python")
    rules = yara.compile(filepath=str(rules_path))
    matches = rules.match(str(path))
    return [{"rule": m.rule, "namespace": m.namespace,
             "tags": m.tags, "strings": [str(s) for s in (m.strings or [])[:8]]}
            for m in matches]


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="PE or ELF file")
    parser.add_argument("--rules", help="optional YARA rule file to also run")


def run(args: argparse.Namespace) -> int:
    try:
        data = Path(args.file).read_bytes()
        _kind, binary = open_binary(args.file)
    except (ValueError, OSError) as exc:
        fail(str(exc))
    results = detect(binary, data)
    results["file"] = args.file
    if args.rules:
        results["yara"] = yara_scan(Path(args.file), Path(args.rules))
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({k: results[k] for k in (
            "file", "verdict", "import_count", "entry_section",
            "high_entropy_sections", "writable_exec")}))
        if results["signatures"]:
            print()
            print(render_rows(results["signatures"],
                              columns=["packer", "indicator", "confidence"]))
        for hint in results["heuristics"]:
            note(f"heuristic: {hint}")
        if results["verdict"] in ("packed", "likely packed/protected"):
            warn(f"{results['verdict']} — unpack in an isolated lab VM before "
                 f"further analysis; see `gravyard reverse unpack --help`")
    success(f"verdict: {results['verdict']}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "packer",
        parents=[common_flags()],
        help="identify packers/crypters via signatures and heuristics",
        description="Packer/crypter detector — section/magic signatures plus "
                    "entropy/import/entry heuristics; optional YARA rules.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="packer", parents=[common_flags()],
        description="Packer detector (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
