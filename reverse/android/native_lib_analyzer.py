#!/usr/bin/env python3
"""Native library analyzer — the .so files inside an APK.

For every lib/<abi>/*.so: architecture (from the ELF header), size,
dynamic dependencies, imports count and a quick packer/anti-analysis pass.
Architecture/ABI mismatches and unexpected dependencies are the usual
findings here.

Examples:
    gravyard reverse native ./app.apk
    gravyard reverse native ./app.apk --json
"""
from __future__ import annotations

import argparse
import json
import sys
import zipfile
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success, warn

from reverse.formats.elf_parser import ELF, ELFFormatError
from reverse.protection.anti_debug_detector import detect as anti_debug


def inspect_elf(name: str, blob: bytes) -> dict:
    record = {"name": name, "size": len(blob)}
    try:
        elf = ELF(blob)
    except ELFFormatError as exc:
        record["error"] = str(exc)
        return record
    record.update({
        "arch": elf.MACHINES.get(elf.e_machine, f"0x{elf.e_machine:x}"),
        "bits": elf.bits,
        "type": elf.TYPES.get(elf.e_type, str(elf.e_type)),
        "soname": (elf.dynamic_strings(14, _dynstr(elf)) or [""])[0] or "",
        "needed": elf.needed_libraries(),
        "imports": len(elf.imports()),
        "exports": len(elf.exports()),
        "compiler": elf.compiler_comment() or "",
        "stripped": elf.section_by_name(".symtab") is None,
    })
    findings = anti_debug(blob, set(s["name"] for s in elf.imports()))
    if findings["count"]:
        record["anti_analysis"] = findings["verdict"]
    return record


def _dynstr(elf: ELF) -> bytes:
    section = elf.section_by_name(".dynstr")
    return elf.section_data(section) if section else b""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="APK file")


def run(args: argparse.Namespace) -> int:
    path = Path(args.file)
    if not zipfile.is_zipfile(path):
        fail(f"not a valid APK/zip: {path}")
    libraries = []
    with zipfile.ZipFile(path) as bundle:
        for name in sorted(bundle.namelist()):
            if name.startswith("lib/") and name.endswith(".so"):
                libraries.append(inspect_elf(name, bundle.read(name)))
    abis = sorted({lib["name"].split("/")[1] for lib in libraries
                   if lib["name"].count("/") >= 2 and "error" not in lib})
    results = {"file": args.file, "library_count": len(libraries),
               "abis": abis, "libraries": libraries}
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({"file": args.file,
                             "library_count": len(libraries),
                             "abis": ", ".join(abis) or "(none)"}))
        if libraries:
            print()
            print(render_rows([{k: lib.get(k, "") for k in
                                ("name", "arch", "bits", "imports",
                                 "exports", "anti_analysis")}
                               for lib in libraries]))
            for lib in libraries:
                if lib.get("anti_analysis"):
                    warn(f"{lib['name']}: {lib['anti_analysis']}")
                if lib.get("stripped"):
                    note(f"{lib['name']}: stripped (no .symtab)")
        else:
            note("no native libraries (pure-Java/Kotlin APK, or "
                 "extractNativeLibs=false layout)")
    success(f"{len(libraries)} native lib(s), ABIs: {abis}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "native",
        parents=[common_flags()],
        help="inspect .so libraries inside an APK (arch, deps, imports)",
        description="Native library analyzer — per-ABI ELF inspection of "
                    "APK lib/ entries with anti-analysis cross-check.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="native", parents=[common_flags()],
        description="Native library analyzer (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
