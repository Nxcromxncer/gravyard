#!/usr/bin/env python3
"""Metadata extractor — EXIF, author, software and GPS from files or URLs.

For each file (a path, directory, or remote URL):
- images: EXIF via Pillow (camera, timestamps, software, GPS → coordinates)
- PDF: Info dictionary (Author/Creator/Producer/dates) — PyMuPDF if
  installed, byte-level parse otherwise
- OOXML (docx/xlsx/pptx): docProps core+app properties via stdlib zipfile

Metadata leaks authors, internal paths and sometimes locations — this tool
shows what your documents give away. Use it on documents you are authorized
to process.

Examples:
    gravyard crawler metadata ./documents/
    gravyard crawler metadata photo.jpg
    gravyard crawler metadata https://in-scope.example/report.pdf
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlparse

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success

from crawler.core.request_manager import RequestManager
from crawler.core.storage import ResultStore
from crawler.extraction.document_extractor import (
    parse_pdf_info, parse_ooxml_properties,
)

IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".tiff", ".tif", ".webp", ".heic"}
DOC_EXTS = {".pdf", ".docx", ".xlsx", ".pptx"}

RATIONAL_KEYS = ("GPSLatitude", "GPSLongitude")


def _exif_value(value) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip("\x00").strip()
    return str(value)


def _gps_decimal(values, refs) -> float | None:
    """(deg, min, sec) rationals + N/S/E/W ref → signed decimal degrees."""
    try:
        if not values or not refs:
            return None
        deg, minutes, seconds = (float(v) for v in values[:3])
        decimal = deg + minutes / 60 + seconds / 3600
        if str(refs).upper() in ("S", "W"):
            decimal = -decimal
        return round(decimal, 6)
    except (TypeError, ValueError, ZeroDivisionError):
        return None


def image_metadata(path: Path) -> dict:
    try:
        from PIL import Image, ExifTags  # Pillow — optional extra
    except ModuleNotFoundError:
        return {"warning": "Pillow not installed — no EXIF; pip install Pillow"}
    try:
        image = Image.open(path)
    except Exception as exc:
        return {"warning": f"cannot open image: {exc}"}
    fields: dict = {"format": image.format, "dimensions":
                    f"{image.size[0]}x{image.size[1]}" if image.size else ""}
    exif = image.getexif()
    if not exif:
        fields["warning"] = "no EXIF data"
        return fields
    names = {tag: name for tag, name in ExifTags.TAGS.items()}
    gps_raw = {}
    for tag, value in exif.items():
        name = names.get(tag, str(tag))
        if name == "GPSInfo":
            continue
        cleaned = _exif_value(value)
        if cleaned and name not in ("ExifOffset",):
            fields[name] = cleaned[:200]
    try:
        gps_ifd = exif.get_ifd(0x8825)  # GPSInfo IFD
        gps_names = {tag: name for tag, name in ExifTags.GPSTAGS.items()}
        gps_raw = {gps_names.get(tag, str(tag)): val for tag, val in gps_ifd.items()}
    except Exception:
        pass
    if gps_raw:
        lat = _gps_decimal(gps_raw.get("GPSLatitude"), gps_raw.get("GPSLatitudeRef"))
        lon = _gps_decimal(gps_raw.get("GPSLongitude"), gps_raw.get("GPSLongitudeRef"))
        if lat is not None and lon is not None:
            fields["gps"] = {"latitude": lat, "longitude": lon,
                             "maps": f"https://maps.google.com/?q={lat},{lon}"}
    return fields


def document_metadata(path: Path) -> dict:
    ext = path.suffix.lower()
    if ext == ".pdf":
        try:
            import fitz  # PyMuPDF, optional
            with fitz.open(path) as doc:
                return {k: str(v) for k, v in (doc.metadata or {}).items() if v}
        except ModuleNotFoundError:
            return parse_pdf_info(path.read_bytes()) \
                if path.stat().st_size < 20_000_000 else {}
        except Exception as exc:
            return {"warning": str(exc)}
    if ext in (".docx", ".xlsx", ".pptx"):
        return parse_ooxml_properties(path)
    return {}


def file_metadata(path: Path) -> dict:
    ext = path.suffix.lower()
    record = {
        "file": str(path),
        "size": path.stat().st_size if path.exists() else 0,
        "type": ext.lstrip(".") or "unknown",
    }
    if ext in IMAGE_EXTS:
        record.update({"kind": "image", "metadata": image_metadata(path)})
    elif ext in DOC_EXTS:
        record.update({"kind": "document", "metadata": document_metadata(path)})
    else:
        record.update({"kind": "other", "metadata": {}})
    meta = record.get("metadata") or {}
    interesting = [k for k in meta
                   if k.lower() in ("author", "artist", "creator", "producer",
                                    "software", "gps", "company", "comments",
                                    "make", "model", "dc:creator",
                                    "cp:lastmodifiedby", "creationdate",
                                    "moddate", "dcterms:created")]
    record["privacy_interesting"] = interesting
    return record


def collect_metadata(source: str, *, timeout: float = 20.0) -> list[dict]:
    """Metadata for a file, directory, or URL."""
    if "://" in source:
        rm = RequestManager(timeout=timeout)
        try:
            response = rm.get(source)
        finally:
            rm.close()
        if not response.ok:
            raise ConnectionError(response.error or f"HTTP {response.status}")
        suffix = Path(urlparse(source).path).suffix.lower()
        tmp = Path("/tmp") / f"gravyard-meta-{abs(hash(source))}{suffix}"
        tmp.write_bytes(response.body)
        try:
            return [file_metadata(tmp)]
        finally:
            tmp.unlink(missing_ok=True)
    path = Path(source).expanduser()
    if path.is_dir():
        files = sorted(child for child in path.iterdir()
                       if child.is_file() and child.suffix.lower() in
                       (IMAGE_EXTS | DOC_EXTS))
        return [file_metadata(child) for child in files]
    if path.is_file():
        return [file_metadata(path)]
    raise FileNotFoundError(f"no such file or directory: {path}")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("source", help="file, directory, or URL")
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    try:
        records = collect_metadata(args.source, timeout=args.timeout)
    except (ConnectionError, FileNotFoundError) as exc:
        fail(str(exc))
    if not records:
        note("no supported files found (images: jpg/png/tiff/webp; docs: pdf/docx/xlsx/pptx)")
        return 0
    flagged = sum(1 for r in records if r.get("privacy_interesting"))
    results = {"source": args.source, "files": len(records),
               "privacy_interesting_files": flagged, "records": records}
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        rows = []
        for record in records:
            meta = record.get("metadata") or {}
            rows.append({
                "file": record["file"],
                "kind": record["kind"],
                "interesting": ", ".join(record["privacy_interesting"]) or "-",
                "author": meta.get("Author") or meta.get("Artist")
                          or meta.get("dc:creator") or meta.get("author") or "",
                "software": meta.get("Software") or meta.get("Producer")
                            or meta.get("app:Application") or "",
                "gps": "yes" if meta.get("gps") else "no",
            })
        print(render_rows(rows))
        if flagged:
            note(f"{flagged} file(s) carry author/software/GPS metadata — "
                 "strip before publishing")
    target = urlparse(args.source).hostname if "://" in args.source else "local"
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "metadata", target or "local", results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "metadata",
        parents=[common_flags()],
        help="EXIF/author/software/GPS metadata from files or URLs",
        description="Metadata extractor — what your images and documents "
                    "leak: authors, software, timestamps, GPS coordinates.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="metadata", parents=[common_flags()],
        description="Metadata extractor (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
