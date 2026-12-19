#!/usr/bin/env python3
"""Resource extractor — dump resources embedded in PE files.

Walks the .rsrc directory tree and reports (or with --out, extracts) every
resource: icons, cursors, dialogs, version info, RCDATA blobs, manifests.
Large RCDATA payloads in samples are a classic payload-carrier location.

Static extraction only — extracted blobs are data, never executed.

Examples:
    gravyard reverse resources ./program.exe
    gravyard reverse resources ./program.exe --out ./res/ --json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success

from reverse.formats.pe_parser import PE


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="PE file with a .rsrc section")
    parser.add_argument("--out", metavar="DIR", help="extract resources into DIR")


def run(args: argparse.Namespace) -> int:
    try:
        binary = PE(Path(args.file).read_bytes())
    except (ValueError, OSError) as exc:
        fail(f"cannot parse PE: {exc}")
    resources = binary.resources()
    record = {"file": args.file, "count": len(resources), "resources": resources}
    if args.json:
        print(json.dumps(record, indent=2, default=str))
    else:
        print(render_record({"file": args.file, "count": len(resources)}))
        if resources:
            print()
            print(render_rows(resources, columns=["type", "name_id",
                                                  "language", "size", "rva"]))
        else:
            note("no resource directory")
    if args.out:
        out_dir = Path(args.out)
        extracted = 0
        for resource in resources:
            if resource["offset"] is None or not resource["size"]:
                continue
            blob = binary.data[resource["offset"]:
                               resource["offset"] + resource["size"]]
            digest = hashlib.sha256(blob).hexdigest()[:12]
            target = out_dir / f"{resource['type']}_{resource['name_id']}_{digest}.bin"
            out_dir.mkdir(parents=True, exist_ok=True)
            target.write_bytes(blob)
            extracted += 1
        note(f"extracted {extracted} blob(s) into {out_dir} — data only, "
             f"scan before opening")
    success(f"{len(resources)} resource(s)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "resources",
        parents=[common_flags()],
        help="list/dump resources from the PE .rsrc directory",
        description="Resource extractor — .rsrc tree walk (icons, dialogs, "
                    "RCDATA payloads) with optional blob dump.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="resources", parents=[common_flags()],
        description="PE resource extractor (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
