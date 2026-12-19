#!/usr/bin/env python3
"""Anti-VM detector — static indicators of virtual-machine evasion.

Scans imports, strings and byte patterns for VM/sandbox detection
families: VMware/VirtualBox/QEMU/Hyper-V/Xen artifacts (services,
drivers, registry keys, MAC prefixes), CPUID-based checks, timing
skirts and known sandbox process names.

Static signatures only — matching a technique is not running it.

Examples:
    gravyard reverse anti-vm ./sample.exe
    gravyard reverse anti-vm ./sample.bin --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, render_rows, success, warn

from reverse.formats.any_binary import open_binary
from reverse.extraction.string_extractor import extract_strings

STRING_FAMILIES = [
    # (needle, family, severity, note)
    ("vmware", "VMware", "high", "VMware artifacts"),
    ("vbox", "VirtualBox", "high", "VirtualBox artifacts"),
    ("virtualbox", "VirtualBox", "high", "VirtualBox artifacts"),
    ("qemu", "QEMU", "high", "QEMU artifacts"),
    ("xen", "Xen", "medium", "Xen artifacts"),
    ("hyper-v", "Hyper-V", "medium", "Hyper-V artifacts (often legit on Windows)"),
    ("vmtoolsd", "VMware", "high", "VMware Tools service"),
    ("vmwaretools", "VMware", "high", "VMware Tools"),
    ("vboxservice", "VirtualBox", "high", "VBoxService"),
    ("vboxguest", "VirtualBox", "high", "VBoxGuest drivers"),
    ("qemu-ga", "QEMU", "high", "QEMU guest agent"),
    ("red hat paravirtualization", "Xen/KVM", "medium", "paravirt bus name"),
    ("harden\\description\\system\\bios", "BIOS/DMI", "medium",
     "BIOS/DMI registry probing"),
    ("windllvmware", "VMware", "high", "VMware DLL probe"),
    ("pipe\\vmware", "VMware", "high", "VMware backdoor pipe"),
    ("sandbox", "sandbox", "low", "generic sandbox references"),
    (" virus", "AV", "low", "anti-virus strings (heuristic)"),
    ("analysis", "sandbox", "low", "analysis strings"),
]
BYTE_PATTERNS = [
    (b"\x0f\xa2", "CPUID instruction (VM detection via CPUID)", "high"),
    (b"\x0f\x31", "RDTSC (timing-based VM evasion)", "low"),
    (b"VMXh", "VMware backdoor port 0x5658 magic", "high"),
    (b"VBox", "VirtualBox magic", "medium"),
]
IMPORT_HINTS = {
    "cpuid": "CPUID intrinsic import",
    "EnumProcesses": "process enumeration (sandbox tool detection)",
    "CreateToolhelp32Snapshot": "process enumeration (sandbox tool detection)",
    "GetSystemFirmwareTable": "firmware table probing (VM detection)",
    "SetupDiEnumDeviceInfo": "device enumeration (VM hardware detection)",
}


def detect(data: bytes, import_names: set[str]) -> dict:
    strings = [s.lower() for s in extract_strings(data, 4)]
    text = "\n".join(strings)
    findings = []
    seen = set()
    for needle, family, severity, note in STRING_FAMILIES:
        if needle in text and (family, needle) not in seen:
            seen.add((family, needle))
            findings.append({"technique": f"{family}: {note}",
                             "severity": severity,
                             "evidence": f"string '{needle}'"})
    for pattern, label, severity in BYTE_PATTERNS:
        count = data.count(pattern)
        if count and (pattern != b"\x0f\x31" or count >= 4):
            findings.append({"technique": label, "severity": severity,
                             "evidence": f"{count} occurrence(s) of "
                                         f"{pattern.hex()}"})
    for name, label in IMPORT_HINTS.items():
        if name in import_names:
            findings.append({"technique": label, "severity": "medium",
                             "evidence": f"import {name}"})
    findings.sort(key=lambda f: -{"high": 3, "medium": 2, "low": 1}[
        f["severity"]])
    high = [f for f in findings if f["severity"] == "high"]
    return {"findings": findings, "count": len(findings),
            "high_severity": len(high),
            "verdict": ("VM-evasion present" if high else
                        "weak indicators" if findings else "none found")}


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="PE or ELF file")


def run(args: argparse.Namespace) -> int:
    try:
        data = Path(args.file).read_bytes()
        _kind, binary = open_binary(args.file)
    except (ValueError, OSError) as exc:
        fail(str(exc))
    import_names: set[str] = set()
    from reverse.formats.any_binary import is_elf
    if is_elf(binary):
        import_names = {s["name"] for s in binary.imports()}
    else:
        for descriptor in binary.imports():
            import_names.update(f["name"] for f in descriptor["functions"])
    results = detect(data, import_names)
    results["file"] = args.file
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({k: results[k] for k in (
            "file", "verdict", "count", "high_severity")}))
        if results["findings"]:
            print()
            print(render_rows(results["findings"],
                              columns=["severity", "technique", "evidence"]))
        if results["high_severity"]:
            warn("VM-evasion indicators — detonate in a hardened lab VM "
                 "(hide VM artifacts) or analyze statically")
    success(results["verdict"])
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "anti-vm",
        parents=[common_flags()],
        help="detect VM/sandbox evasion techniques (static)",
        description="Anti-VM detector — VMware/VBox/QEMU/Xen artifacts, "
                    "CPUID/RDTSC patterns, sandbox-process probes.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="anti-vm", parents=[common_flags()],
        description="Anti-VM detector (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
