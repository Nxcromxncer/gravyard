#!/usr/bin/env python3
"""Reverse engineering report — the Binary Intelligence Analyzer battery.

One command runs the static battery over a PE/ELF (or APK) and composes a
markdown/HTML report: identification, headers, sections+entropy, imports
with flags, compiler estimate, packer verdict, anti-debug/anti-VM checks,
strings/IOCs — everything the focused tools produce, aggregated.

Static analysis only; the sample is parsed, never executed.

Examples:
    gravyard reverse report ./sample.exe
    gravyard reverse report ./sample.bin --html report.html
    gravyard reverse report ./app.apk --out triage.md --json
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
from core.output import fail, note, render_record, success, warn

from reverse.android.apk_analyzer import analyze_apk, build_markdown as apk_md
from reverse.extraction.debug_info import inspect as debug_inspect
from reverse.extraction.ioc_extractor import extract_iocs
from reverse.extraction.string_extractor import analyze as strings_analyze
from reverse.formats.any_binary import is_elf, open_binary
from reverse.formats.binary_identifier import identify_bytes
from reverse.formats.compiler_fingerprint import fingerprint_pe, fingerprint_elf
from reverse.formats.import_export import import_rows
from reverse.protection.anti_debug_detector import detect as anti_debug
from reverse.protection.anti_vm_detector import detect as anti_vm
from reverse.protection.entropy_analyzer import verdict as entropy_verdict
from reverse.formats.pe_parser import shannon


def analyze(path: Path) -> dict:
    data = path.read_bytes()
    identity = identify_bytes(data[:1024], name=path.name)
    results: dict = {"file": str(path), "identity": identity}

    if identity["family"] in ("apk", "zip", "dex") and \
            (identity["family"] == "apk" or zipfile.is_zipfile(path)):
        results["android"] = analyze_apk(path)
        results["mode"] = "android"
        return results

    try:
        kind, binary = open_binary(path)
    except (ValueError, OSError):
        results["mode"] = "raw"
        analysis = strings_analyze(data)
        results["strings"] = {"total": analysis["total"],
                              "classes": analysis["classes"]}
        results["iocs"] = {k: v[:20] for k, v in extract_iocs(data).items() if v}
        return results

    results["mode"] = kind
    overall_entropy = round(shannon(data), 3)
    results["headers"] = binary.summary()
    results["entropy"] = {
        "overall": overall_entropy,
        "verdict": entropy_verdict(overall_entropy),
        "sections": {s["name"]: s["entropy"] for s in binary.sections},
    }
    results["imports"] = import_rows(binary)
    results["compiler"] = fingerprint_elf(binary) if is_elf(binary) \
        else fingerprint_pe(binary)
    results["packer"] = {
        k: v for k, v in
        _packer_summary(path, data, binary).items()}
    results["anti_debug"] = anti_debug(data,
                                       _import_names(binary, kind))
    results["anti_vm"] = anti_vm(data, _import_names(binary, kind))
    results["debug"] = debug_inspect(binary)
    strings = strings_analyze(data)
    results["strings"] = {"total": strings["total"],
                          "classes": strings["classes"]}
    results["iocs"] = {k: v[:20] for k, v in extract_iocs(data).items() if v}
    return results


def _import_names(binary, kind: str) -> set[str]:
    if is_elf(binary):
        return {s["name"] for s in binary.imports()}
    names = set()
    for descriptor in binary.imports():
        names.update(f["name"] for f in descriptor["functions"])
    return names


def _packer_summary(path: Path, data: bytes, binary) -> dict:
    from reverse.protection.packer_detector import detect as packer_detect
    detection = packer_detect(binary, data)
    return {"verdict": detection["verdict"],
            "signatures": detection["signatures"],
            "heuristics": detection["heuristics"]}


def build_markdown(path: Path, results: dict) -> str:
    if results.get("mode") == "android":
        return apk_md(path, results.get("android", {}))
    identity = results.get("identity", {})
    lines = [
        f"# Reverse engineering report — {path.name}",
        "",
        f"> Authorized-use note: static analysis of a binary under the "
        f"operator's authorization. The sample was parsed, never executed.",
        "",
        "## Identification",
        "",
        f"- **format**: {identity.get('format')} "
        f"({identity.get('family')}, {identity.get('size')} bytes)",
    ]
    headers = results.get("headers") or {}
    entropy = results.get("entropy") or {}
    if results.get("mode") in ("pe", "elf"):
        lines += [
            f"- **architecture**: {headers.get('machine')} "
            f"({'PE' + str(headers.get('bits')) if results['mode'] == 'pe' else 'ELF' + str(headers.get('bits'))})",
            f"- **entry**: {headers.get('entry_rva') or headers.get('entry')}",
            f"- **compiler**: {' / '.join(results['compiler']['guesses'])}",
            f"- **entropy**: {entropy.get('overall')} ({entropy.get('verdict')})",
        ]
        packer = results.get("packer", {})
        lines += ["", "## Packer / protection", "",
                  f"**verdict**: {packer.get('verdict')}"]
        for hint in packer.get("heuristics", []):
            lines.append(f"- {hint}")
        for hit in packer.get("signatures", []):
            lines.append(f"- signature: {hit['packer']} ({hit['indicator']})")
        for label, key in (("Anti-debugging", "anti_debug"),
                           ("Anti-VM", "anti_vm")):
            section = results.get(key, {})
            lines += ["", f"## {label}", "",
                      f"**verdict**: {section.get('verdict')} "
                      f"({section.get('count', 0)} finding(s))"]
            for finding in section.get("findings", [])[:10]:
                lines.append(f"- [{finding['severity']}] "
                             f"{finding['technique']} — {finding['evidence']}")
        imports = results.get("imports", [])
        interesting = [row["name"] for row in imports if row["interesting"]]
        lines += ["", "## Imports", "",
                  f"{len(imports)} import(s) across "
                  f"{len({i['dll'] for i in imports if i['dll']})} module(s)"]
        if interesting:
            lines.append("")
            lines.append(f"**Flagged**: {', '.join(interesting[:15])}")
        debug = results.get("debug") or {}
        if debug.get("pdb_path"):
            lines += ["", "## Debug info", "",
                      f"- PDB referenced: `{debug['pdb_path']}`"]
        iocs = results.get("iocs") or {}
        if iocs:
            lines += ["", "## IOCs", ""]
            for kind_name, values in iocs.items():
                if values:
                    lines.append(f"- **{kind_name}**: "
                                 f"{', '.join(map(str, values[:8]))}")
    else:
        strings = results.get("strings") or {}
        lines.append(f"- **strings**: {strings.get('total')}")
        iocs = results.get("iocs") or {}
        if iocs:
            lines += ["", "## IOCs", ""]
            for kind_name, values in iocs.items():
                if values:
                    lines.append(f"- **{kind_name}**: "
                                 f"{', '.join(map(str, values[:8]))}")
    lines.append("")
    return "\n".join(lines)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="PE, ELF, APK or raw sample")
    parser.add_argument("--out", help="write markdown report to FILE")
    parser.add_argument("--html", metavar="FILE",
                        help="also write HTML (uses crawler report renderer)")


def run(args: argparse.Namespace) -> int:
    path = Path(args.file)
    if not path.is_file():
        fail(f"no such file: {path}")
    results = analyze(path)
    markdown = build_markdown(path, results)
    if args.out:
        Path(args.out).write_text(markdown, encoding="utf-8")
    if args.html:
        from crawler.reporting.osint_report import markdown_to_html
        Path(args.html).write_text(markdown_to_html(markdown),
                                   encoding="utf-8")
    if args.json:
        print(json.dumps(results, indent=2, default=str))
        return 0
    if results.get("mode") == "android":
        android = results.get("android", {})
        manifest = android.get("manifest", {})
        print(render_record({
            "file": str(path),
            "package": manifest.get("package"),
            "permissions": len(manifest.get("permissions", [])),
            "components": len(manifest.get("components", [])),
            "dangerous_apis": (android.get("dangerous") or {}).get("total"),
            "native_libs": len(android.get("native", [])),
        }))
    else:
        headers = results.get("headers") or {}
        entropy = results.get("entropy") or {}
        print(render_record({
            "file": str(path),
            "format": (results.get("identity") or {}).get("format"),
            "arch": headers.get("machine"),
            "compiler": " / ".join((results.get("compiler") or {})
                                   .get("guesses", [])),
            "entropy": f"{entropy.get('overall')} ({entropy.get('verdict')})",
            "packer": (results.get("packer") or {}).get("verdict"),
            "anti_debug": (results.get("anti_debug") or {}).get("verdict"),
            "anti_vm": (results.get("anti_vm") or {}).get("verdict"),
            "imports": len(results.get("imports", [])),
            "iocs": sum(len(v) for v in (results.get("iocs") or {}).values()),
        }))
        flagged = [row["name"] for row in results.get("imports", [])
                   if row["interesting"]]
        if flagged:
            warn(f"flagged imports: {', '.join(flagged[:10])}")
    if args.out:
        success(f"report: {args.out}")
    if args.html:
        success(f"html: {args.html}")
    note("samples stay static here — dynamic detonation only in disposable, "
         "network-isolated VMs (SCOPE.md)")
    success("report battery complete")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "report",
        parents=[common_flags()],
        help="aggregate static battery into a markdown/HTML triage report",
        description="Binary analysis report generator — identify + headers + "
                    "entropy + imports + compiler + packer + anti-* + IOCs.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="report", parents=[common_flags()],
        description="Reverse engineering report generator (authorized use "
                    "only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
