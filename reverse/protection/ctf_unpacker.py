#!/usr/bin/env python3
"""CTF binary unpacker — guided unpacking for lab binaries.

For UPX-style packed CTF/crackme binaries (your own lab files only), this
tool: confirms the packer via the packer detector, shows where the packed
image lives, and can attempt an automatic unpack using the system `upx`
binary (--upx, requires upx installed) into an output file. For everything
else it produces the static unpacking worksheet — entropy profile, entry
section, tail-transfer hints — for the manual OEP hunt in your debugger.

Never executes the target. Dynamic unpacking belongs in a disposable VM.

Examples:
    gravyard reverse unpack ./crackme_packed
    gravyard reverse unpack ./crackme_packed --upx --out unpacked.bin
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success, warn

from reverse.formats.any_binary import is_elf, open_binary
from reverse.protection import packer_detector

WORKSHEET = [
    "1. Run under a debugger in a disposable VM; break on the unpacker's "
    "tail transfer (UPX: the far jump after in-place decompression).",
    "2. At the jump, set a hardware breakpoint on the destination — that is "
    "the OEP (original entry point).",
    "3. Dump the process memory image from the debugger.",
    "4. Rebuild the import table (Scylla or equivalent) because the loader "
    "resolved imports at runtime.",
    "5. Verify: `gravyard reverse packer ./dumped` should lose the packed "
    "signature and imports should reappear.",
]


def upx_available() -> str | None:
    return shutil.which("upx")


def try_upx(source: Path, output: Path) -> dict:
    upx = upx_available()
    if not upx:
        return {"attempted": False,
                "error": "upx not installed (pacman -S upx / apt install upx)"}
    command = [upx, "-d", str(source), "-o", str(output)]
    try:
        proc = subprocess.run(command, capture_output=True, text=True,
                              timeout=60)
    except subprocess.TimeoutExpired:
        return {"attempted": True, "error": "upx timed out"}
    return {"attempted": True, "exit": proc.returncode,
            "stdout_tail": proc.stdout.strip()[-500:],
            "stderr_tail": proc.stderr.strip()[-500:],
            "output": str(output) if output.exists() else None,
            "ok": proc.returncode == 0 and output.exists()}


def analyze(path: Path) -> dict:
    data = path.read_bytes()
    _kind, binary = open_binary(path)
    detection = packer_detector.detect(binary, data)
    sections = binary.sections
    if is_elf(binary):
        entry = f"0x{binary.e_entry:x}"
        entry_section = binary.section_of_address(binary.e_entry)
        pack_section = next((s["name"] for s in sections
                             if "upx" in s["name"].lower()), None)
    else:
        entry = f"0x{binary.entry_rva:x} (rva)"
        offset = binary.rva_to_offset(binary.entry_rva)
        entry_section = None
        for section in sections:
            if offset is not None and section["raw_ptr"] <= offset < \
                    section["raw_ptr"] + section["raw_size"]:
                entry_section = section["name"]
        pack_section = next((s["name"] for s in sections
                             if "upx" in s["name"].lower()), None)
    is_upx = any(hit["packer"] == "UPX" for hit in detection["signatures"])
    return {
        "file": str(path),
        "verdict": detection["verdict"],
        "packer_signatures": detection["signatures"],
        "is_upx": is_upx,
        "entry": entry,
        "entry_section": entry_section,
        "suggested_original_section": pack_section.replace("1", "0").replace("2", "0")
        if pack_section else None,
        "sections": [{k: s[k] for k in ("name", "raw_size" if not is_elf(binary)
                                        else "size", "entropy")}
                     for s in sections],
        "upx_installed": bool(upx_available()),
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="packed lab binary (PE or ELF)")
    parser.add_argument("--upx", action="store_true",
                        help="attempt automatic `upx -d` (needs upx installed)")
    parser.add_argument("--out", help="output path for the unpacked file")


def run(args: argparse.Namespace) -> int:
    path = Path(args.file)
    try:
        results = analyze(path)
    except (ValueError, OSError) as exc:
        fail(str(exc))
    unpack_result = None
    if args.upx:
        if not results["is_upx"]:
            fail("--upx only supports UPX-packed binaries "
                 "(verdict was: " + results["verdict"] + ")")
        out = Path(args.out) if args.out else \
            path.with_name(path.stem + "_unpacked" + path.suffix)
        unpack_result = try_upx(path, out)
        results["upx_result"] = unpack_result
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({k: results[k] for k in (
            "file", "verdict", "is_upx", "entry", "entry_section",
            "suggested_original_section", "upx_installed")}))
        if results["packer_signatures"]:
            print()
            print(render_rows(results["packer_signatures"],
                              columns=["packer", "indicator", "confidence"]))
        if unpack_result:
            print()
            if unpack_result.get("ok"):
                success(f"unpacked to {unpack_result['output']} — verify with "
                        f"`gravyard reverse packer`")
            else:
                warn(f"upx failed: {unpack_result.get('error') or
                                  unpack_result.get('stderr_tail', '')}")
        else:
            note("manual unpacking worksheet:")
            for line in WORKSHEET:
                note("  " + line)
            warn("detonate packed binaries only inside a disposable, "
                 "network-isolated lab VM")
    success(f"verdict: {results['verdict']}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "unpack",
        parents=[common_flags()],
        help="guided/assisted unpacking of packed lab binaries",
        description="CTF binary unpacker — packer confirmation, UPX auto-"
                    "unpack via system upx, manual-OEP worksheet for the rest.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="unpack", parents=[common_flags()],
        description="CTF binary unpacker (lab binaries only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
