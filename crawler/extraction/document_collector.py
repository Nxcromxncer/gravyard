#!/usr/bin/env python3
"""Document collector — find (and optionally download) public documents.

Crawls a page (plus its links, bounded) and indexes every link to a
document — pdf/docx/xlsx/pptx/csv/zip. With --download, saves the files
(scope-checked, size-capped) and records sha256 hashes so the collection
can be diffed later with `metadata` and `doc-text`.

Examples:
    gravyard crawler docs https://in-scope.example
    gravyard crawler docs https://in-scope.example --download ./docs/ --max-pages 20
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlparse

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import note, render_record, render_rows, success, warn

from crawler.core.html_extract import extract_page, is_html_content_type
from crawler.core.request_manager import RequestManager
from crawler.core.scope_manager import ScopeManager
from crawler.core.storage import ResultStore
from crawler.engine.url_manager import normalize

DOC_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv", "odt",
            "ods", "odp", "rtf", "zip"}
MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024


def doc_ext(url: str) -> str | None:
    path = urlparse(url).path.lower()
    match = re.search(r"\.([a-z0-9]{2,5})$", path)
    if match and match.group(1) in DOC_EXTS:
        return match.group(1)
    return None


def filename_for(url: str) -> str:
    name = Path(unquote(urlparse(url).path)).name or "document"
    return re.sub(r"[^\w.\-]+", "_", name)[-120:]


def collect_documents(site_url: str, rm: RequestManager, scope: ScopeManager,
                      max_pages: int) -> tuple[list[dict], int]:
    """Scan up to max_pages same-scope pages → (documents, pages_fetched)."""
    documents: dict[str, dict] = {}
    visited: set[str] = set()
    queue = [normalize(site_url, site_url) or site_url]
    fetched = 0
    while queue and len(visited) < max_pages:
        current = queue.pop(0)
        if current in visited:
            continue
        visited.add(current)
        response = rm.get(current)
        fetched += 1
        if not response.ok or not is_html_content_type(response.content_type()):
            continue
        parsed = extract_page(response.text)
        for link in parsed["links"]:
            href = link.get("href") or ""
            if href.lower().startswith(("mailto:", "tel:", "javascript:")):
                continue
            absolute = normalize(href, current)
            if not absolute:
                continue
            ext = doc_ext(absolute)
            if ext:
                if absolute not in documents:
                    documents[absolute] = {
                        "url": absolute, "ext": ext,
                        "source": current, "link_text": link.get("text", "")[:100],
                    }
            elif scope.allows(absolute)[0] and absolute not in visited:
                queue.append(absolute)
    return list(documents.values()), fetched


def download(doc: dict, rm: RequestManager, directory: Path) -> dict:
    response = rm.get(doc["url"])
    if not response.ok:
        return {"downloaded": False, "error": response.error or response.status}
    if len(response.body) > MAX_DOWNLOAD_BYTES:
        return {"downloaded": False, "error": "exceeds 50MB cap"}
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / filename_for(doc["url"])
    stem, counter = target.stem, 1
    while target.exists():
        target = directory / f"{stem}_{counter}{target.suffix}"
        counter += 1
    target.write_bytes(response.body)
    return {
        "downloaded": True,
        "path": str(target),
        "size": len(response.body),
        "sha256": hashlib.sha256(response.body).hexdigest(),
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", help="site URL to scan for documents")
    parser.add_argument("--download", metavar="DIR",
                        help="download the documents into DIR")
    parser.add_argument("--max-pages", type=int, default=10)
    parser.add_argument("--max-dl", type=int, default=25,
                        help="max documents downloaded (default 25)")
    parser.add_argument("--delay", type=float, default=0.5)
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--allow-private", action="store_true")
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    seed = args.url if "://" in args.url else f"https://{args.url}"
    scope = ScopeManager([seed], allow_private=args.allow_private)
    rm = RequestManager(delay=args.delay, timeout=args.timeout, scope=scope)
    try:
        docs, fetched = collect_documents(seed, rm, scope, max(1, args.max_pages))
        if args.download:
            for doc in docs[:max(0, args.max_dl)]:
                doc.update(download(doc, rm, Path(args.download).expanduser()))
    finally:
        rm.close()
    counts: dict[str, int] = {}
    for doc in docs:
        counts[doc["ext"]] = counts.get(doc["ext"], 0) + 1
    results = {
        "seed": seed,
        "pages_fetched": fetched,
        "count": len(docs),
        "extensions": counts,
        "documents": docs,
    }
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({"pages_fetched": fetched, "count": len(docs),
                             "extensions": counts or "(none)"}))
        if docs:
            print()
            print(render_rows(docs, columns=["ext", "url", "source"]))
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "docs", urlparse(seed).hostname or seed, results)
    if path:
        success(f"saved {path}")
    if args.download:
        got = sum(1 for d in docs if d.get("downloaded"))
        warn(f"{got} document(s) downloaded to {args.download} — third-party "
             f"content; scan before opening") if got else None
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "docs",
        parents=[common_flags()],
        help="find (and optionally download) linked public documents",
        description="Document collector — indexes pdf/docx/xlsx/pptx/csv/zip "
                    "links, optional size-capped download with sha256.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="docs", parents=[common_flags()],
        description="Document collector (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
