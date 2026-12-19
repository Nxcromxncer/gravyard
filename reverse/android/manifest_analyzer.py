#!/usr/bin/env python3
"""APK manifest analyzer — permissions, components, security flags.

Parses the binary AndroidManifest.xml (stdlib AXML parser) and reports:
package identity, SDK levels, every uses-permission (with dangerous ones
flagged), the four component types with exported/permission attributes,
debuggable/allowBackup/cleartext-traffic flags and intent-filter actions.

Examples:
    gravyard reverse manifest ./app.apk
    gravyard reverse manifest ./app.apk --xml --json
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

from reverse.android.axml_parser import (
    find_elements, manifest_from_apk, parse_axml, render_xml,
)

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS": "SMS read",
    "android.permission.SEND_SMS": "SMS send",
    "android.permission.RECEIVE_SMS": "SMS intercept",
    "android.permission.READ_CONTACTS": "contacts read",
    "android.permission.WRITE_CONTACTS": "contacts write",
    "android.permission.ACCESS_FINE_LOCATION": "precise location",
    "android.permission.ACCESS_COARSE_LOCATION": "coarse location",
    "android.permission.RECORD_AUDIO": "microphone",
    "android.permission.CAMERA": "camera",
    "android.permission.READ_CALL_LOG": "call log",
    "android.permission.WRITE_CALL_LOG": "call log write",
    "android.permission.READ_PHONE_STATE": "device/IMSI identifiers",
    "android.permission.READ_PHONE_NUMBERS": "phone numbers",
    "android.permission.WRITE_EXTERNAL_STORAGE": "external storage write",
    "android.permission.READ_EXTERNAL_STORAGE": "external storage read",
    "android.permission.MANAGE_EXTERNAL_STORAGE": "all-files access",
    "android.permission.SYSTEM_ALERT_WINDOW": "overlay windows",
    "android.permission.REQUEST_INSTALL_PACKAGES": "sideloading apps",
    "android.permission.QUERY_ALL_PACKAGES": "installed-app enumeration",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "accessibility (input capture)",
    "android.permission.RECEIVE_BOOT_COMPLETED": "boot persistence",
    "android.permission.FOREGROUND_SERVICE": "background services",
}


def analyze_manifest(tree: dict) -> dict:
    manifest = find_elements(tree, "manifest")
    root = manifest[0] if manifest else tree
    application = next((find_elements(tree, "application") or [{}]), {})
    app_attrs = application.get("attrs", {}) if isinstance(application, dict) \
        else {}

    permissions = []
    for element in find_elements(tree, "uses-permission"):
        name = element["attrs"].get("name", "")
        permissions.append({
            "permission": name,
            "risk": DANGEROUS_PERMISSIONS.get(name, ""),
        })

    components = []
    for ctype in ("activity", "service", "receiver", "provider"):
        for element in find_elements(tree, ctype):
            attrs = element["attrs"]
            filters = find_elements(element, "intent-filter")
            actions = [action["attrs"].get("name", "")
                       for f in filters for action in find_elements(f, "action")]
            components.append({
                "type": ctype,
                "name": attrs.get("name", "?"),
                "exported": attrs.get("exported",
                                      "true" if filters else "(implicit)"),
                "permission": attrs.get("permission", ""),
                "intent_actions": actions[:6],
            })

    sdk = next(iter(find_elements(tree, "uses-sdk")), {})
    return {
        "package": root.get("attrs", {}).get("package", "?"),
        "version_name": root.get("attrs", {}).get("versionName", ""),
        "version_code": root.get("attrs", {}).get("versionCode", ""),
        "min_sdk": sdk.get("attrs", {}).get("minSdkVersion", ""),
        "target_sdk": sdk.get("attrs", {}).get("targetSdkVersion", ""),
        "permissions": permissions,
        "dangerous_permissions": [p for p in permissions if p["risk"]],
        "components": components,
        "exported_components": [c for c in components
                                if str(c["exported"]).lower() == "true"],
        "debuggable": str(app_attrs.get("debuggable", "false")).lower(),
        "allow_backup": str(app_attrs.get("allowBackup", "")).lower(),
        "cleartext_traffic": str(app_attrs.get("usesCleartextTraffic",
                                               "")).lower(),
        "network_security_config": app_attrs.get("networkSecurityConfig", ""),
        "app_name": app_attrs.get("label", ""),
    }


def collect(apk_path) -> tuple[dict, dict]:
    tree = parse_axml(manifest_from_apk(apk_path))
    return analyze_manifest(tree), tree


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="APK (or a raw binary manifest XML)")
    parser.add_argument("--xml", action="store_true",
                        help="also print the decoded manifest XML")


def run(args: argparse.Namespace) -> int:
    path = Path(args.file)
    if not path.is_file():
        fail(f"no such file: {path}")
    try:
        if path.name.lower() == "androidmanifest.xml" or \
                path.suffix.lower() == ".xml":
            tree = parse_axml(path.read_bytes())
        else:
            tree = parse_axml(manifest_from_apk(path))
    except (ValueError, OSError, KeyError) as exc:
        fail(f"cannot read manifest: {exc}")
    results, _tree = analyze_manifest(tree), tree
    results["file"] = args.file
    if args.json:
        print(json.dumps({**results, "tree": tree}, indent=2, default=str))
    else:
        print(render_record({k: results[k] for k in (
            "package", "version_name", "version_code", "min_sdk",
            "target_sdk", "debuggable", "allow_backup", "cleartext_traffic")}))
        if results["dangerous_permissions"]:
            print()
            print(render_rows(results["dangerous_permissions"],
                              columns=["risk", "permission"]))
        print()
        print(render_rows(results["components"],
                          columns=["type", "name", "exported",
                                   "intent_actions"]))
        if results["debuggable"] == "true":
            warn("debuggable=true — release builds must not be debuggable")
        if results["allow_backup"] == "true":
            note("allowBackup=true — app data extractable via adb backup")
        if results["exported_components"]:
            warn(f"{len(results['exported_components'])} exported "
                 f"component(s) — check each for authorization checks")
    if args.xml:
        print()
        print(render_xml(tree))
    success(f"{len(results['permissions'])} permission(s), "
            f"{len(results['components'])} component(s)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "manifest",
        parents=[common_flags()],
        help="decode AndroidManifest.xml: permissions, components, flags",
        description="APK manifest analyzer — binary-XML manifest decoding "
                    "with dangerous-permission and exported-component flags.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="manifest", parents=[common_flags()],
        description="APK manifest analyzer (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
