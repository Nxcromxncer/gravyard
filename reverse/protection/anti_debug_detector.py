#!/usr/bin/env python3
"""Anti-debugging detector — static indicators of anti-analysis tricks.

Scans imports, strings and byte patterns for the common anti-debugging
families: IsDebuggerPresent/CheckRemoteDebuggerPresent, NtQueryInformation
(ProcessDebugPort/Flags), PEB BeingDebugged reads, int3 padding patterns,
timing checks (rdtsc pairs), ptrace self-attach (ELF), and
OutputDebugString tricks.

Static signatures only — detecting a technique is not executing it.

Lab/CTF focus: run on binaries you built or captured in your own lab.

Examples:
    gravyard reverse anti-debug ./crackme
    gravyard reverse anti-debug ./sample.exe --json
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
from core.output import fail, note, render_record, render_rows, success, warn

from reverse.formats.any_binary import is_elf, open_binary
from reverse.extraction.string_extractor import extract_strings

# (id, label, severity, kind) — kind: import / string / bytes
SIGNATURES = [
    ("IsDebuggerPresent", "kernel32 IsDebuggerPresent (classic PEB check)",
     "high", "import"),
    ("CheckRemoteDebuggerPresent",
     "kernel32 CheckRemoteDebuggerPresent", "high", "import"),
    ("NtQueryInformationProcess",
     "ntdll NtQueryInformationProcess (ProcessDebugPort/Flags/ObjectHandle)",
     "high", "import"),
    ("NtSetInformationThread",
     "ntdll NtSetInformationThread (HideFromDebugger)", "medium", "import"),
    ("OutputDebugString", "OutputDebugString (LastError trick)", "medium",
     "import"),
    ("GetTickCount", "GetTickCount timing check", "low", "import"),
    ("QueryPerformanceCounter", "QueryPerformanceCounter timing check", "low",
     "import"),
    ("GetSystemTime", "GetSystemTime timing check", "low", "import"),
    ("ptrace", "ptrace (self-attach / TRACEME, ELF anti-debug)", "high",
     "import"),
    ("proc_self_status", "/proc/self/status TracerPid check (ELF)", "high",
     "string"),
    ("ptrace_scope", "ptrace references (ELF)", "high", "string"),
]
BYTE_PATTERNS = [
    ("int3_fill", b"\xcc\xcc\xcc", "int3 padding runs", "medium"),
    ("rdtsc_pair", b"\x0f\x31", "rddtsc instruction (timing checks)", "low"),
    ("int2d", b"\xcd\x2d", "int 2d (anti-debug interrupt)", "high"),
]


def detect(binary, data: bytes) -> dict:
    import_names = set()
    strings = []
    if is_elf(binary):
        import_names = {s["name"] for s in binary.imports()}
        strings = extract_strings(data, 4)
    else:
        for descriptor in binary.imports():
            import_names.update(f["name"] for f in descriptor["functions"])
        strings = extract_strings(data, 4)
    text = "\n".join(strings).lower()

    findings = []
    for signature, label, severity, kind in SIGNATURES:
        if kind == "import" and signature in import_names:
            findings.append({"technique": label, "severity": severity,
                             "evidence": f"import {signature}"})
        elif kind == "string" and signature.split("_")[0] in text:
            if signature == "ptrace_scope" and "ptrace" in text:
                findings.append({"technique": label, "severity": severity,
                                 "evidence": "string 'ptrace'"})
            elif signature == "proc_self_status" and "/proc/self/status" in text:
                findings.append({"technique": label, "severity": severity,
                                 "evidence": "string /proc/self/status"})
    for pattern_id, pattern, label, severity in BYTE_PATTERNS:
        count = data.count(pattern)
        if count and (pattern_id != "int3_fill" or count >= 3):
            findings.append({"technique": label, "severity": severity,
                             "evidence": f"{count} occurrence(s) of "
                                         f"{pattern.hex()}"})
    findings.sort(key=lambda f: -{"high": 3, "medium": 2, "low": 1}[
        f["severity"]])
    high = [f for f in findings if f["severity"] == "high"]
    return {"findings": findings, "count": len(findings),
            "high_severity": len(high),
            "verdict": ("anti-debugging present" if high else
                        "weak/no indicators" if findings else "none found")}


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="PE or ELF file")


def run(args: argparse.Namespace) -> int:
    try:
        data = Path(args.file).read_bytes()
        _kind, binary = open_binary(args.file)
    except (ValueError, OSError) as exc:
        fail(str(exc))
    results = detect(binary, data)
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
            warn("anti-debugging indicators — expect breakpoints/anti-trace "
                 "tricks during dynamic analysis in your lab")
    success(results["verdict"])
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "anti-debug",
        parents=[common_flags()],
        help="detect common anti-debugging techniques (static)",
        description="Anti-debugging detector — imports/strings/byte patterns "
                    "for IsDebuggerPresent, NtQueryInformationProcess, ptrace, "
                    "int3/int2d, timing checks.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="anti-debug", parents=[common_flags()],
        description="Anti-debugging detector (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
