#!/usr/bin/env python3
"""APK static analyzer — the one-command Android triage battery.

Chains the focused tools against one APK (or dex): manifest (permissions,
exported components, security flags), dex summaries, dangerous-API scan,
native libraries and IOC-bearing strings — then can write a markdown
report. Nothing is installed on any device; nothing is executed.

Examples:
    gravyard reverse apk ./app.apk
    gravyard reverse apk ./app.apk --out report.md --json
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

from reverse.android.dangerous_api import scan as dangerous_scan
from reverse.android.dex_analyzer import load as load_dex
from reverse.android.manifest_analyzer import collect as manifest_collect
from reverse.android.native_lib_analyzer import inspect_elf
from reverse.extraction.ioc_extractor import extract_iocs

STEPS = ("manifest", "dex", "dangerous", "native", "iocs", "report")


def analyze_apk(path: Path) -> dict:
    results = {"file": str(path)}
    failures = []
    try:
        manifest, _tree = manifest_collect(path)
        results["manifest"] = {
            k: manifest[k] for k in (
                "package", "version_name", "version_code", "min_sdk",
                "target_sdk", "debuggable", "allow_backup",
                "cleartext_traffic", "permissions", "components",
                "dangerous_permissions", "exported_components")
        }
    except (ValueError, KeyError, OSError) as exc:
        failures.append(f"manifest: {exc}")
    try:
        dex_files = load_dex(path)
        results["dex"] = [{k: summary[k] for k in
                           ("name", "version", "classes", "methods", "strings",
                            "fields")}
                          for _name, dex in dex_files
                          for summary in [dex.summary()]]
        results["dangerous"] = dangerous_scan(dex_files)
    except (ValueError, zipfile.BadZipFile, OSError) as exc:
        failures.append(f"dex: {exc}")
        results["dangerous"] = {"total": 0, "categories": {},
                                "method_hits": [], "string_hits": []}
    try:
        import zipfile
        libraries = []
        with zipfile.ZipFile(path) as bundle:
            for name in sorted(bundle.namelist()):
                if name.startswith("lib/") and name.endswith(".so"):
                    libraries.append(inspect_elf(name, bundle.read(name)))
        results["native"] = libraries
    except (zipfile.BadZipFile, OSError) as exc:
        failures.append(f"native: {exc}")
        results["native"] = []
    blob = path.read_bytes()
    iocs = extract_iocs(blob)
    results["iocs"] = {k: v[:25] for k, v in iocs.items() if v}
    results["failures"] = failures
    return results


def build_markdown(apk: Path, results: dict) -> str:
    lines = [f"# APK static analysis — {apk.name}", ""]
    lines.append("> Authorized-use note: static triage of an APK you are "
                 "authorized to analyze. Nothing was executed.")
    lines.append("")
    manifest = results.get("manifest", {})
    lines.append("## Identity")
    lines.append("")
    lines.append(f"- **package**: `{manifest.get('package', '?')}` "
                 f"v{manifest.get('version_name', '?')} "
                 f"(code {manifest.get('version_code', '?')})")
    lines.append(f"- **SDK**: min {manifest.get('min_sdk', '?')} / target "
                 f"{manifest.get('target_sdk', '?')}")
    flags = [f"debuggable={manifest.get('debuggable', '?')}",
             f"allowBackup={manifest.get('allow_backup', '?')}",
             f"cleartextTraffic={manifest.get('cleartext_traffic', '?')}"]
    lines.append(f"- **flags**: {', '.join(flags)}")
    lines.append("")
    lines.append("## Permissions")
    lines.append("")
    for permission in manifest.get("dangerous_permissions", []):
        lines.append(f"- `{permission['permission']}` — {permission['risk']}")
    if not manifest.get("dangerous_permissions"):
        lines.append("- no dangerous permissions")
    lines.append("")
    exported = manifest.get("exported_components", [])
    lines.append(f"## Components ({len(manifest.get('components', []))} total)")
    lines.append("")
    if exported:
        lines.append("**Exported:**")
        lines.append("")
        for component in exported:
            lines.append(f"- `{component['type']}` {component['name']}")
        lines.append("")
    lines.append("## Dangerous API usage")
    lines.append("")
    dangerous = results.get("dangerous", {})
    lines.append(f"{dangerous.get('total', 0)} finding(s): "
                 f"{json.dumps(dangerous.get('categories', {}))}")
    lines.append("")
    lines.append("## Native libraries")
    lines.append("")
    for lib in results.get("native", []):
        lines.append(f"- `{lib.get('name')}` {lib.get('arch', '?')} "
                     f"imports={lib.get('imports', '?')} "
                     f"{lib.get('anti_analysis', '')}")
    if not results.get("native"):
        lines.append("- none")
    lines.append("")
    lines.append("## IOCs in package strings")
    lines.append("")
    for kind, values in results.get("iocs", {}).items():
        if values:
            lines.append(f"- **{kind}**: {', '.join(map(str, values[:8]))}")
    lines.append("")
    if results.get("failures"):
        lines.append("## Analysis failures")
        lines.append("")
        for failure in results["failures"]:
            lines.append(f"- {failure}")
        lines.append("")
    return "\n".join(lines)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="APK file")
    parser.add_argument("--out", help="write markdown report to FILE")


def run(args: argparse.Namespace) -> int:
    apk = Path(args.file)
    if not apk.is_file():
        fail(f"no such file: {apk}")
    if not zipfile.is_zipfile(apk):
        fail(f"not an APK (zip): {apk}")
    results = analyze_apk(apk)
    if args.out:
        Path(args.out).write_text(build_markdown(apk, results),
                                  encoding="utf-8")
        results["report"] = args.out
    if args.json:
        print(json.dumps(results, indent=2, default=str))
        return 0
    manifest = results.get("manifest", {})
    print(render_record({
        "package": manifest.get("package"),
        "version": manifest.get("version_name"),
        "sdk": f"{manifest.get('min_sdk')}/{manifest.get('target_sdk')}",
        "permissions": len(manifest.get("permissions", [])),
        "dangerous_permissions": len(manifest.get("dangerous_permissions", [])),
        "components": len(manifest.get("components", [])),
        "exported": len(manifest.get("exported_components", [])),
        "dangerous_apis": (results.get("dangerous") or {}).get("total"),
        "native_libs": len(results.get("native", [])),
        "ioc_kinds": len(results.get("iocs", {})),
    }))
    if manifest.get("debuggable") == "true":
        warn("debuggable=true — debug/leaked build")
    if results.get("dangerous", {}).get("total"):
        warn(f"{results['dangerous']['total']} risky API usage(s) — "
             f"see `gravyard reverse dangerous` for details")
    if results.get("report"):
        success(f"report: {results['report']}")
    success(f"triage complete ({len(results.get('failures', []))} step "
            f"failure(s))")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "apk",
        parents=[common_flags()],
        help="one-command APK triage battery (manifest/dex/native/IOCs)",
        description="APK static analyzer — Android Security Inspector: "
                    "manifest, dex, dangerous APIs, native libs, IOCs, "
                    "optional markdown report.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="apk", parents=[common_flags()],
        description="APK static analyzer (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
