#!/usr/bin/env python3
"""Document content extractor — text and properties from collected files.

Supported (best-effort, stdlib-first):
- PDF: text via PyMuPDF when installed; Info-dict metadata via byte parsing
- DOCX/PPTX/XLSX (OOXML): text and core properties via zipfile+ElementTree
- plain text/markdown/csv: read directly

Examples:
    gravyard crawler doc-text ./documents/annual-report.pdf
    gravyard crawler doc-text https://in-scope.example/report.docx --json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import zipfile
from pathlib import Path
from urllib.parse import urlparse
from xml.etree import ElementTree as ET

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, success

from crawler.core.request_manager import RequestManager
from crawler.core.storage import ResultStore

PDF_INFO_RE = re.compile(
    r"/(Author|Creator|Producer|Title|Subject|Keywords|CreationDate|ModDate)"
    r"\s*\(([^)]{0,300})\)")

TEXT_EXTS = {".txt", ".md", ".csv", ".log", ".json", ".xml", ".yaml", ".yml"}


def parse_pdf_info(raw: bytes) -> dict:
    """Best-effort PDF Info dictionary from raw bytes (no deps)."""
    try:
        text = raw[:2_000_000].decode("latin-1", errors="ignore")
    except Exception:
        return {}
    info = {}
    for key, value in PDF_INFO_RE.findall(text):
        clean = re.sub(r"\\([()\\])", r"\1", value).strip()
        if clean:
            info[key] = clean[:200]
    return info


def parse_ooxml_properties(path: Path) -> dict:
    """docProps/core.xml + app.xml from an OOXML file (docx/xlsx/pptx)."""
    props: dict = {}
    try:
        with zipfile.ZipFile(path) as bundle:
            core = bundle.read("docProps/core.xml")
        root = ET.fromstring(core)
        for element in root.iter():
            tag = element.tag.split("}")[-1]
            if element.text and element.text.strip():
                props[tag] = element.text.strip()[:300]
    except (KeyError, zipfile.BadZipFile, ET.ParseError, OSError):
        pass
    try:
        with zipfile.ZipFile(path) as bundle:
            app = bundle.read("docProps/app.xml")
        root = ET.fromstring(app)
        for element in root.iter():
            tag = element.tag.split("}")[-1]
            if tag in ("Application", "AppVersion", "Company") and element.text:
                props[f"app:{tag}"] = element.text.strip()[:200]
    except (KeyError, zipfile.BadZipFile, ET.ParseError, OSError):
        pass
    return props


def _strip_xml_text(xml_bytes: bytes) -> str:
    try:
        text = xml_bytes.decode("utf-8", errors="replace")
    except Exception:
        return ""
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def extract_text(path: Path) -> tuple[str, dict, list[str]]:
    """Return (text, properties, notes) for one file — best effort."""
    ext = path.suffix.lower()
    notes: list[str] = []
    props: dict = {}
    if ext == ".pdf":
        try:
            import fitz  # PyMuPDF, optional
            with fitz.open(path) as doc:
                text = "\n".join(page.get_text() for page in doc)
                props = {k: str(v) for k, v in (doc.metadata or {}).items() if v}
        except ModuleNotFoundError:
            notes.append("PyMuPDF not installed — no PDF text (metadata only); "
                         "pip install PyMuPDF")
            text = ""
            props = parse_pdf_info(path.read_bytes()) if path.stat().st_size < 20_000_000 else {}
        return text, props, notes
    if ext in (".docx", ".xlsx", ".pptx"):
        props = parse_ooxml_properties(path)
        body = {
            ".docx": "word/document.xml",
            ".pptx": "ppt/slides/slide1.xml",  # first slide as a taste
            ".xlsx": "xl/sharedStrings.xml",
        }[ext]
        try:
            with zipfile.ZipFile(path) as bundle:
                if ext == ".pptx":
                    slides = sorted(n for n in bundle.namelist()
                                    if re.fullmatch(r"ppt/slides/slide\d+\.xml", n))
                    text = " ".join(_strip_xml_text(bundle.read(s)) for s in slides)
                else:
                    text = _strip_xml_text(bundle.read(body))
        except (KeyError, zipfile.BadZipFile, OSError) as exc:
            notes.append(f"cannot read {ext} body: {exc}")
            text = ""
        return text, props, notes
    if ext in TEXT_EXTS:
        try:
            return path.read_text(encoding="utf-8", errors="replace"), props, notes
        except OSError as exc:
            return "", props, [str(exc)]
    return "", props, [f"unsupported extension: {ext}"]


def collect_text(source: str, timeout: float = 20.0) -> tuple[str, dict, list[str], dict]:
    """Extract from a local path (or URL) → (text, props, notes, file_info)."""
    if "://" in source:
        rm = RequestManager(timeout=timeout)
        try:
            response = rm.get(source)
        finally:
            rm.close()
        if not response.ok:
            raise ConnectionError(response.error or f"HTTP {response.status}")
        suffix = Path(urlparse(source).path).suffix.lower()
        tmp = Path("/tmp") / f"gravyard-doc-{abs(hash(source))}{suffix}"
        tmp.write_bytes(response.body)
        try:
            text, props, notes = extract_text(tmp)
        finally:
            tmp.unlink(missing_ok=True)
        info = {"source": source, "size": len(response.body), "status": response.status}
        return text, props, notes, info
    path = Path(source).expanduser()
    if not path.is_file():
        raise FileNotFoundError(f"no such file: {path}")
    text, props, notes = extract_text(path)
    info = {"source": str(path), "size": path.stat().st_size}
    return text, props, notes, info


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("source", help="file path or URL (pdf/docx/xlsx/pptx/text)")
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    try:
        text, props, notes, info = collect_text(args.source, args.timeout)
    except (ConnectionError, FileNotFoundError, ValueError) as exc:
        fail(str(exc))
    results = {
        **info,
        "properties": props,
        "notes": notes,
        "stats": {"chars": len(text), "words": len(text.split())},
        "text": text[:100_000],
    }
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({**info, **results["stats"],
                             "properties": props or "(none)"}))
        if text:
            print()
            print(text[:2000])
            if len(text) > 2000:
                note(f"... {results['stats']['chars'] - 2000} more chars — use --json or --out")
        for note_line in notes:
            note(note_line)
    target = urlparse(info["source"]).hostname or "local"
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "doc-text", target, results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "doc-text",
        parents=[common_flags()],
        help="extract text and properties from a document (pdf/docx/xlsx/...)",
        description="Document content extractor — text + core properties from "
                    "collected files, stdlib-first.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="doc-text", parents=[common_flags()],
        description="Document content extractor (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
