#!/usr/bin/env python3
"""Binary file identifier — executable/container formats from magic bytes.

A fast triage question every analysis starts with: what IS this file?
Pure stdlib, pure functions.

Examples:
    gravyard reverse identify ./program
    gravyard reverse identify ./program --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, success

MAGIC_RULES = [
    # (offset, magic, name, format family)
    (0, b"MZ", "PE executable (MZ)", "pe"),
    (0, b"\x7fELF", "ELF executable", "elf"),
    (0, b"\xcf\xfa\xed\xfe", "Mach-O (32-bit LE)", "macho"),
    (0, b"\xca\xfe\xba\xbe", "Mach-O universal / Java class", "macho"),
    (0, b"\xfe\xed\xfa\xce", "Mach-O (32-bit BE)", "macho"),
    (0, b"dex\n", "Android DEX", "dex"),
    (0, b"PK\x03\x04", "ZIP archive (may be APK/JAR/OOXML)", "zip"),
    (0, b"\x1f\x8b", "GZIP archive", "archive"),
    (0, b"7z\xbc\xaf\x27\x1c", "7-Zip archive", "archive"),
    (0, b"Rar!", "RAR archive", "archive"),
    (0, b"\x89PNG\r\n\x1a\n", "PNG image", "image"),
    (0, b"\xff\xd8\xff", "JPEG image", "image"),
    (0, b"GIF8", "GIF image", "image"),
    (0, b"%PDF", "PDF document", "pdf"),
    (0, b"#!/", "Script (shebang)", "script"),
    (0x8001, b"CD001", "ISO 9660 image", "archive"),
]


def identify_bytes(data: bytes, name: str = "") -> dict:
    """Classify a file from its magic bytes — pure, unit-testable."""
    result = {"name": name, "size": len(data), "format": "unknown", "family": "unknown"}
    for offset, magic, label, family in MAGIC_RULES:
        if data[offset:offset + len(magic)] == magic:
            result["format"], result["family"] = label, family
            break
    if result["family"] == "zip":
        lowered = data[:65536].lower()
        if b"androidmanifest.xml" in lowered and b"classes.dex" in lowered:
            result["format"], result["family"] = "Android APK", "apk"
        elif b"meta-inf/" in lowered:
            result["format"], result["family"] = "JAR archive", "jar"
    if result["format"] == "unknown" and data[:1024].isascii() and \
            b"\x00" not in data[:256]:
        result["format"], result["family"] = "text", "text"
    if result["family"] == "pe":
        # distinguish PE32 vs PE32+ and .NET early for convenience
        import struct
        try:
            lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if data[lfanew:lfanew + 4] == b"PE\x00\x00":
                opt_magic = struct.unpack_from("<H", data, lfanew + 24)[0]
                result["pe_bits"] = 64 if opt_magic == 0x20B else 32
        except (struct.error, IndexError):
            result["format"] = "MZ header (truncated PE?)"
    return result


def identify_file(path: Path) -> dict:
    data = path.read_bytes()[:2_000_000]  # magic only needs the head
    result = identify_bytes(data, name=path.name)
    result["path"] = str(path)
    if result["family"] == "apk" or path.suffix.lower() == ".apk":
        import zipfile
        try:
            with zipfile.ZipFile(path) as bundle:
                names = {n.lower() for n in bundle.namelist()}
                if "androidmanifest.xml" in names:
                    result["is_zip_valid"] = True
                    result["entries"] = len(names)
        except zipfile.BadZipFile:
            result["is_zip_valid"] = False
    return result


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="file to identify")


def run(args: argparse.Namespace) -> int:
    path = Path(args.file)
    if not path.is_file():
        fail(f"no such file: {path}")
    record = identify_file(path)
    if args.json:
        print(json.dumps(record, indent=2, default=str))
    else:
        print(render_record(record))
    success(f"{record['format']} ({record['family']})")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "identify",
        parents=[common_flags()],
        help="identify executable/container format from magic bytes",
        description="Binary file identifier — PE/ELF/Mach-O/APK/DEX/archives "
                    "via magic bytes and structure checks.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="identify", parents=[common_flags()],
        description="Binary file identifier (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
