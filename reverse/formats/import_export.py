#!/usr/bin/env python3
"""Import/export analyzer — the binary's external interface.

PE: import descriptors per DLL with function names/ordinals; export table.
ELF: undefined dynsym symbols (imports) and defined dynsym (exports),
DT_NEEDED libraries.

Interesting-import flagging (LoadLibrary/GetProcAddress pairs,
WinExec/URLDownloadToFile, crypto APIs) feeds the triage view; the same
lists back the packer/anti-* detectors and the report.

Examples:
    gravyard reverse imports ./program.exe
    gravyard reverse imports ./program --exports --json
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

INTERESTING_IMPORTS = {
    "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
    "GetProcAddress", "VirtualAlloc", "VirtualProtect", "WriteProcessMemory",
    "CreateRemoteThread", "WinExec", "ShellExecuteA", "ShellExecuteW",
    "URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenA",
    "WSAStartup", "socket", "connect", "CreateProcessA", "CreateProcessW",
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess", "OutputDebugStringA", "SetWindowsHookExA",
    "RegSetValueExA", "CryptEncrypt", "CryptDecrypt", "BCryptEncrypt",
    "pthread_create", "dlopen", "dlsym", "ptrace", "fork", "execve",
}


def pe_import_rows(binary) -> list[dict]:
    rows = []
    for descriptor in binary.imports():
        for function in descriptor["functions"]:
            rows.append({"dll": descriptor["dll"],
                         "name": function["name"],
                         "ordinal": function["ordinal"] or "",
                         "interesting": function["name"] in INTERESTING_IMPORTS})
    return rows


def elf_import_rows(binary) -> list[dict]:
    return [{"dll": "", "name": s["name"], "ordinal": "",
             "interesting": s["name"] in INTERESTING_IMPORTS}
            for s in binary.imports()]


def import_rows(binary) -> list[dict]:
    return elf_import_rows(binary) if is_elf(binary) else pe_import_rows(binary)


def export_rows(binary) -> list[dict]:
    if is_elf(binary):
        return [{"name": s["name"], "address": f"0x{s['value']:x}",
                 "type": s["type"]}
                for s in binary.exports()]
    exports = binary.exports()
    if not exports:
        return []
    return [{"name": e["name"], "address": f"0x{e['rva']:x}", "type": "FUNC?"}
            for e in exports["names"]]


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="PE or ELF file")
    parser.add_argument("--exports", action="store_true",
                        help="show exports instead of imports")
    parser.add_argument("--all", action="store_true",
                        help="list every row (default: interesting + summary)")


def run(args: argparse.Namespace) -> int:
    try:
        kind, binary = open_binary(args.file)
    except (ValueError, OSError) as exc:
        fail(str(exc))
    if args.exports:
        rows = export_rows(binary)
        summary = {"file": args.file, "kind": kind, "export_count": len(rows)}
    else:
        rows = import_rows(binary)
        dlls = sorted({r["dll"] for r in rows if r["dll"]})
        interesting = [r["name"] for r in rows if r["interesting"]]
        summary = {"file": args.file, "kind": kind,
                   "import_count": len(rows),
                   "dlls": dlls,
                   "interesting": interesting}
    if args.json:
        print(json.dumps({**summary, "rows": rows}, indent=2, default=str))
    else:
        print(render_record(summary))
        if rows:
            print()
            shown = rows if args.all else \
                ([r for r in rows if r["interesting"]] or rows)[:60]
            print(render_rows(shown))
            if len(shown) < len(rows):
                note(f"... {len(rows) - len(shown)} more rows — use --all or --json")
        else:
            note("none found")
        if not args.exports:
            flagged = [r["name"] for r in rows if r["interesting"]]
            if flagged:
                warn(f"interesting imports: {', '.join(flagged[:12])}")
    success(f"{len(rows)} {'export' if args.exports else 'import'} row(s)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "imports",
        parents=[common_flags()],
        help="list imports (or --exports): DLLs, functions, interesting flags",
        description="Import/export analyzer — the binary's external interface "
                    "with triage flagging of risky APIs.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="imports", parents=[common_flags()],
        description="Import/export analyzer (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
