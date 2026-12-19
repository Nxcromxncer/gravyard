#!/usr/bin/env python3
"""Export stored results to CSV / Markdown / XLSX.

Takes one stored result file (or any JSON with a list of records or a
``urls``/``emails``/``results``/``snapshots`` style list field) and writes
CSV (stdlib), a markdown table, or — with openpyxl installed — XLSX.

Examples:
    gravyard crawler export gravyard-crawler/example_org/urls.json --format csv
    gravyard crawler export crawl.json --format md --out table.md
    gravyard crawler export docs.json --format xlsx --out docs.xlsx
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_rows, success

from crawler.core.storage import load_json_file

RECORD_KEYS = ("urls", "emails", "handles", "results", "snapshots", "matches",
               "hosts", "endpoints", "documents", "records", "parameters",
               "profiles", "breaches", "items")


def flatten(value, depth: int = 0) -> str:
    if isinstance(value, (dict, list)):
        if depth >= 2:
            return json.dumps(value, default=str)[:200]
        if isinstance(value, dict):
            return ", ".join(f"{k}={flatten(v, depth + 1)}"
                             for k, v in list(value.items())[:6])
        return ", ".join(flatten(v, depth + 1) for v in value[:6])
    return "" if value is None else str(value)


def records_from(payload: dict) -> list[dict]:
    """Pull a list of dict records out of a stored result file."""
    data = payload.get("data", payload) if isinstance(payload, dict) else payload
    if not isinstance(data, dict):
        return []
    for key in RECORD_KEYS:
        value = data.get(key)
        if isinstance(value, list) and value and isinstance(value[0], dict):
            return value
    for value in data.values():
        if isinstance(value, list) and value and isinstance(value[0], dict):
            return value
    return []


def to_csv(rows: list[dict]) -> str:
    buffer = io.StringIO()
    if not rows:
        return ""
    columns: list[str] = []
    seen: set[str] = set()
    for row in rows:
        for key in row:
            if key not in seen:
                seen.add(key)
                columns.append(key)
    writer = csv.writer(buffer)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([flatten(row.get(col)) for col in columns])
    return buffer.getvalue()


def to_markdown(rows: list[dict]) -> str:
    if not rows:
        return "(no records)\n"
    return render_rows(rows) + "\n"


def to_xlsx(rows: list[dict], path: Path) -> bool:
    try:
        from openpyxl import Workbook  # optional extra
    except ModuleNotFoundError:
        return False
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "results"
    columns: list[str] = []
    seen: set[str] = set()
    for row in rows:
        for key in row:
            if key not in seen:
                seen.add(key)
                columns.append(key)
    sheet.append(columns)
    for row in rows:
        sheet.append([flatten(row.get(col)) for col in columns])
    workbook.save(path)
    return True


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="stored result JSON file")
    parser.add_argument("--format", choices=["csv", "md", "xlsx"], default="csv")
    parser.add_argument("--out", help="write to file instead of stdout")


def run(args: argparse.Namespace) -> int:
    try:
        payload = load_json_file(args.file)
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"cannot read {args.file}: {exc}")
    rows = records_from(payload)
    if not rows:
        fail(f"no record list found in {args.file} (looked for: "
             f"{', '.join(RECORD_KEYS)})")
    if args.format == "csv":
        output = to_csv(rows)
    elif args.format == "md":
        output = to_markdown(rows)
    else:
        if not args.out:
            fail("--format xlsx needs --out FILE.xlsx")
        if to_xlsx(rows, Path(args.out)):
            success(f"wrote {args.out} ({len(rows)} rows)")
            return 0
        fail("xlsx needs openpyxl (pip install openpyxl)")
    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
        success(f"wrote {args.out} ({len(rows)} rows)")
    else:
        print(output, end="" if output.endswith("\n") else "\n")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "export",
        parents=[common_flags()],
        help="convert a stored result file to CSV / markdown / XLSX",
        description="Exporter — stored crawler JSON → CSV, markdown table or "
                    "XLSX (openpyxl).",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="export", parents=[common_flags()],
        description="Result exporter (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
