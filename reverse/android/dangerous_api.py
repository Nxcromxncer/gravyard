#!/usr/bin/env python3
"""Dangerous API detector — risky Android API usage from the dex tables.

Matches method references and string constants in classes*.dex against
categorized risk lists: dynamic code loading, process execution, private-
data access (device IDs, location, SMS, contacts, mic/camera), crypto
misuse (ECB, static keys), and reflection. Discovery/triage only — flags
where to look, not verdicts.

Examples:
    gravyard reverse dangerous ./app.apk
    gravyard reverse dangerous ./app.apk --json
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

from reverse.android.dex_analyzer import load

# (category, class substring, method substring) — method "" = class-level
RISKY_METHODS = [
    ("dynamic-loading", "dalvik.system.DexClassLoader", ""),
    ("dynamic-loading", "dalvik.system.PathClassLoader", "loadClass"),
    ("dynamic-loading", "java.lang.System", "load"),
    ("execution", "java.lang.Runtime", "exec"),
    ("execution", "java.lang.ProcessBuilder", "start"),
    ("execution", "java.lang.ProcessBuilder", "command"),
    ("privacy-device", "android.telephony.TelephonyManager", "getDeviceId"),
    ("privacy-device", "android.telephony.TelephonyManager", "getImei"),
    ("privacy-device", "android.telephony.TelephonyManager", "getSubscriberId"),
    ("privacy-device", "android.telephony.TelephonyManager", "getSimSerialNumber"),
    ("privacy-device", "android.net.wifi.WifiInfo", "getMacAddress"),
    ("privacy-device", "android.provider.Settings$Secure", "ANDROID_ID"),
    ("privacy-location", "android.location.LocationManager",
     "getLastKnownLocation"),
    ("privacy-location", "android.location.LocationManager",
     "requestLocationUpdates"),
    ("privacy-sms", "android.telephony.SmsManager", "sendTextMessage"),
    ("privacy-sms", "android.telephony.SmsManager", "sendMultipartTextMessage"),
    ("privacy-contacts", "android.content.ContentResolver", "query"),
    ("privacy-mic", "android.media.MediaRecorder", "setAudioSource"),
    ("privacy-camera", "android.hardware.Camera", "open"),
    ("privacy-camera", "android.hardware.camera2.CameraManager", "openCamera"),
    ("crypto", "javax.crypto.Cipher", "getInstance"),
    ("crypto", "javax.crypto.spec.SecretKeySpec", ""),
    ("reflection", "java.lang.reflect.Method", "invoke"),
    ("reflection", "java.lang.Class", "forName"),
    ("network", "org.apache.http.impl.client.DefaultHttpClient", ""),
    ("network", "java.net.Socket", ""),
    ("network", "javax.net.ssl.HttpsURLConnection", "setHostnameVerifier"),
    ("persistence", "android.content.pm.PackageManager",
     "getInstalledPackages"),
    ("persistence", "android.app.admin.DevicePolicyManager", ""),
]

RISKY_STRINGS = [
    ("crypto-ecb", "/ECB/", "ECB cipher mode (deterministic encryption)"),
    ("crypto-static", "AES/CBC/PKCS5Padding", "stock CBC padding (check key mgmt)"),
    ("hardcoded-secret", "BEGIN RSA PRIVATE KEY", "embedded private key"),
    ("hardcoded-secret", "BEGIN PRIVATE KEY", "embedded private key"),
    ("surveillance", "getDeviceId", "legacy device-id reference in strings"),
    ("debug", "https://", "embedded endpoints — review with `ioc` tool"),
]


def scan(dex_files: list) -> dict:
    method_hits: list[dict] = []
    seen = set()
    for _name, dex in dex_files:
        for ref in dex.method_refs():
            for category, klass, method in RISKY_METHODS:
                if klass in ref["class"] and (not method or method in ref["name"]):
                    key = (category, ref["class"], ref["name"])
                    if key in seen:
                        continue
                    seen.add(key)
                    method_hits.append({
                        "category": category,
                        "class": ref["class"],
                        "method": ref["name"] or "(class use)",
                    })
    string_hits: list[dict] = []
    seen_strings = set()
    for _name, dex in dex_files:
        for value in dex.strings():
            for category, needle, label in RISKY_STRINGS:
                if needle in value and category not in seen_strings:
                    seen_strings.add(category)
                    string_hits.append({
                        "category": category, "note": label,
                        "string": value[:120],
                    })
    by_category: dict[str, int] = {}
    for hit in method_hits + string_hits:
        by_category[hit["category"]] = by_category.get(hit["category"], 0) + 1
    return {"categories": dict(sorted(by_category.items())),
            "method_hits": method_hits, "string_hits": string_hits,
            "total": len(method_hits) + len(string_hits)}


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="APK or .dex file")


def run(args: argparse.Namespace) -> int:
    path = Path(args.file)
    if not path.is_file():
        fail(f"no such file: {path}")
    try:
        dex_files = load(path)
    except (ValueError, zipfile.BadZipFile, OSError) as exc:
        fail(f"cannot read dex: {exc}")
    results = {"file": args.file, **scan(dex_files)}
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({"file": args.file, "total": results["total"],
                             "categories": results["categories"]}))
        if results["method_hits"]:
            print()
            print(render_rows(results["method_hits"][:60],
                              columns=["category", "class", "method"]))
        if results["string_hits"]:
            print()
            print(render_rows(results["string_hits"][:20],
                              columns=["category", "note", "string"]))
        if results["total"]:
            warn("risky API usage found — triage leads only; judge each in "
                 "context (an offline scanner may legitimately use crypto)")
    success(f"{results['total']} finding(s)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "dangerous",
        parents=[common_flags()],
        help="flag risky Android API usage (loading, privacy, crypto, ...)",
        description="Dangerous API detector — dex method refs + strings vs "
                    "categorized risk lists. Triage leads, not verdicts.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dangerous", parents=[common_flags()],
        description="Dangerous API detector (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
