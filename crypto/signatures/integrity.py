#!/usr/bin/env python3
"""File integrity monitor: hash baselines and change detection.

`baseline` walks a directory and records a manifest of hashes; `check`
re-walks and reports what changed. Detects modified, added, removed and
merely-touched (mtime change, same hash) files. Exit code 1 when anything
changed — wire it into cron or CI.

The manifest records file *content* hashes, so it detects changes to files
you can already read. It is not an anti-tamper control: an attacker who can
rewrite your files can rewrite the manifest too. Protect the manifest
elsewhere (sign it with `crypto sig`, store it on other media).

Examples:
    gravyard crypto integrity baseline --root /srv/myapp --out /tmp/base.json
    gravyard crypto integrity check --root /srv/myapp --manifest /tmp/base.json
    gravyard crypto integrity baseline --root . --force      # refresh baseline
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, render_rows, success

ALGORITHMS = ("sha256", "sha1", "md5", "sha3-256", "blake2b")
MANIFEST_VERSION = 1
CHUNK = 1 << 20


def _hash_file(path: Path, algo: str) -> str:
    h = hashlib.new(algo.replace("-", "_"))
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def _walk(root: Path, manifest_name: str | None) -> dict[str, dict]:
    records = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if manifest_name and path.name == manifest_name and path.parent == root:
                continue  # never hash the manifest itself into the baseline
            if path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            records[rel] = {"size": path.stat().st_size, "mtime": path.stat().st_mtime}
    return records


def _load_manifest(path: Path) -> dict:
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        fail(f"cannot read manifest {path}: {exc}")
    for field in ("version", "algo", "root", "files"):
        if field not in manifest:
            fail(f"manifest missing field: {field}")
    return manifest


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("action", choices=("baseline", "check"))
    parser.add_argument("--root", type=Path, required=True, help="directory to monitor")
    parser.add_argument("--algo", default="sha256", choices=ALGORITHMS)
    parser.add_argument("--manifest", type=Path, help="baseline/check: manifest path")
    parser.add_argument("--force", action="store_true", help="baseline: overwrite an existing manifest")


def run(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else "table"
    if not args.root.is_dir():
        fail(f"not a directory: {args.root}")
    manifest_path = args.manifest or Path(str(args.root).rstrip("/") + ".manifest.json")
    manifest_name = manifest_path.name if manifest_path.parent == args.root.resolve() else None

    if args.action == "baseline":
        if manifest_path.exists() and not args.force:
            fail(f"{manifest_path} exists (use --force to overwrite)")
        files = _walk(args.root, manifest_name)
        records = {}
        started = time.monotonic()
        for rel, meta in files.items():
            records[rel] = {**meta, "hash": _hash_file(args.root / rel, args.algo)}
        manifest = {
            "version": MANIFEST_VERSION,
            "algo": args.algo,
            "root": str(args.root.resolve()),
            "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "files": records,
        }
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
        success(f"baseline written: {len(records)} files -> {manifest_path} "
                f"({time.monotonic() - started:.1f}s)")
        print(render_record({"manifest": str(manifest_path), "algo": args.algo,
                             "files": len(records)}, fmt))
        return 0

    manifest = _load_manifest(manifest_path)
    algo = manifest["algo"]
    current = _walk(args.root, manifest_name)
    rows = []
    for rel, old in sorted(manifest["files"].items()):
        path = args.root / rel
        if rel not in current:
            rows.append({"path": rel, "status": "removed", "detail": ""})
            continue
        now_hash = _hash_file(path, algo)
        if now_hash != old["hash"]:
            rows.append({"path": rel, "status": "modified", "detail": f"{old['hash'][:12]} -> {now_hash[:12]}"})
        elif abs(current[rel]["mtime"] - old["mtime"]) > 1:
            rows.append({"path": rel, "status": "touched", "detail": "same hash, new mtime"})
    for rel in sorted(set(current) - set(manifest["files"])):
        rows.append({"path": rel, "status": "added", "detail": ""})

    changed = sum(1 for r in rows if r["status"] in ("modified", "added", "removed"))
    summary = {
        "manifest": str(manifest_path), "algo": algo,
        "files_checked": len(manifest["files"]) + sum(1 for r in rows if r["status"] == "added"),
        "modified": sum(1 for r in rows if r["status"] == "modified"),
        "added": sum(1 for r in rows if r["status"] == "added"),
        "removed": sum(1 for r in rows if r["status"] == "removed"),
        "touched": sum(1 for r in rows if r["status"] == "touched"),
    }
    if args.json:
        print(json.dumps({**summary, "changes": rows}, indent=2))
    else:
        print(render_record(summary))
        if rows:
            print()
            print(render_rows(rows))
        else:
            success("no changes — every file matches the baseline")
    return 1 if changed else 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "integrity",
        parents=[common_flags()],
        help="file integrity monitor: baseline hashes + change detection",
        description="Directory hash baselines with modified/added/removed/touched detection.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="integrity",
        description="Directory hash baselines with modified/added/removed/touched detection.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
