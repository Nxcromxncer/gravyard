#!/usr/bin/env python3
"""Entropy analyzer — whole-file, per-section and rolling-window entropy.

Shannon entropy over bytes: normal code ~5.5-6.5, text ~4-5, packed or
encrypted regions push toward 7.5+. This tool maps where the randomness
lives — the classic first look at "is this packed / where is the payload".

Examples:
    gravyard reverse entropy ./program
    gravyard reverse entropy ./program --window 512 --top 10 --json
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

from reverse.formats.any_binary import open_binary, sections_with_entropy
from reverse.formats.pe_parser import shannon

DEFAULT_WINDOW = 1024
ENTROPY_PACKED = 7.2
ENTROPY_SUSPICIOUS = 6.9


def window_entropies(data: bytes, window: int = DEFAULT_WINDOW,
                     limit: int = 4096) -> list[dict]:
    """Entropy per window with a running offset — pure, unit-testable."""
    rows = []
    for offset in range(0, len(data), window):
        if len(rows) >= limit:
            break
        chunk = data[offset:offset + window]
        rows.append({"offset": offset, "entropy": round(shannon(chunk), 3),
                     "size": len(chunk)})
    return rows


def top_regions(rows: list[dict], top: int = 10) -> list[dict]:
    return sorted(rows, key=lambda r: -r["entropy"])[:top]


def verdict(value: float) -> str:
    if value >= ENTROPY_PACKED:
        return "packed/encrypted"
    if value >= ENTROPY_SUSPICIOUS:
        return "suspicious"
    if value >= 4.0:
        return "normal"
    return "low (sparse/padding)"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="any file (PE/ELF-aware section view)")
    parser.add_argument("--window", type=int, default=DEFAULT_WINDOW)
    parser.add_argument("--top", type=int, default=10,
                        help="highest-entropy windows to show")
    parser.add_argument("--no-sections", action="store_true",
                        help="skip the section table (raw files)")


def run(args: argparse.Namespace) -> int:
    try:
        data = Path(args.file).read_bytes()
    except OSError as exc:
        fail(str(exc))
    overall = round(shannon(data), 3)
    windows = window_entropies(data, max(64, args.window))
    record = {
        "file": args.file,
        "size": len(data),
        "entropy": overall,
        "verdict": verdict(overall),
        "windows": len(windows),
        "window_size": max(64, args.window),
        "top_regions": top_regions(windows, args.top),
        "sections": [],
    }
    if not args.no_sections:
        try:
            _kind, binary = open_binary(args.file)
            record["sections"] = sections_with_entropy(binary)
        except (ValueError, OSError):
            pass  # raw file: window view only
    if args.json:
        print(json.dumps(record, indent=2, default=str))
    else:
        print(render_record({k: record[k] for k in (
            "file", "size", "entropy", "verdict", "window_size", "windows")}))
        if record["sections"]:
            print()
            print(render_rows(record["sections"],
                              columns=["name", "size", "entropy", "type"]))
        print()
        print(render_rows([{**r, "verdict": verdict(r["entropy"])}
                           for r in record["top_regions"]],
                          columns=["offset", "entropy", "size", "verdict"]))
        if record["entropy"] >= ENTROPY_SUSPICIOUS:
            warn("high overall entropy — packed or encrypted content likely; "
                 "run `gravyard reverse packer` next")
    success(f"entropy {overall} ({record['verdict']})")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "entropy",
        parents=[common_flags()],
        help="whole-file, per-section and rolling-window Shannon entropy",
        description="Section entropy analyzer — maps packed/encrypted regions "
                    "in executables.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="entropy", parents=[common_flags()],
        description="Entropy analyzer (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
