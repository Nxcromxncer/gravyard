#!/usr/bin/env python3
"""Result storage for gravyard crawler tools.

OSINT is an accumulation game — individual tools write JSON records into a
per-target directory so ``recon`` and ``report`` can aggregate them later:

    gravyard-crawler/
    └── example_com/
        ├── crawl.json
        ├── dns.json
        └── whois.json

Each file carries a ``_meta`` block (tool, target, timestamp) plus the
payload. Tools call ``ResultStore.save(tool, data)``; the report builder
calls ``load_all(target)``. The default root is ``./gravyard-crawler`` in
the working directory, overridable via gravyard.toml ``[crawler]
output_dir`` or the ``--out-dir`` flag.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from core.config import get_setting

DEFAULT_DIR_NAME = "gravyard-crawler"


def default_root() -> Path:
    configured = get_setting("crawler", "output_dir")
    if configured:
        return Path(str(configured)).expanduser()
    return Path.cwd() / DEFAULT_DIR_NAME


def target_slug(target: str) -> str:
    slug = re.sub(r"[^a-z0-9._-]+", "_", target.lower().strip().rstrip("/"))
    return slug.strip("_") or "unknown"


class ResultStore:
    def __init__(self, out_dir: str | Path | None = None, *, enabled: bool = True):
        self.root = Path(out_dir) if out_dir else default_root()
        self.enabled = enabled

    def dir_for(self, target: str) -> Path:
        return self.root / target_slug(target)

    def save(self, tool: str, target: str, data: dict) -> Path | None:
        """Write <root>/<target>/<tool>.json; returns the path written."""
        if not self.enabled:
            return None
        directory = self.dir_for(target)
        directory.mkdir(parents=True, exist_ok=True)
        payload = {
            "_meta": {
                "tool": tool,
                "target": target,
                "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            },
            "data": data,
        }
        path = directory / f"{tool}.json"
        path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        return path

    def load_all(self, target: str) -> dict[str, dict]:
        """Load every stored tool result for a target: {tool: payload}."""
        directory = self.dir_for(target)
        results: dict[str, dict] = {}
        if not directory.is_dir():
            return results
        for path in sorted(directory.glob("*.json")):
            try:
                results[path.stem] = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
        return results


def load_json_file(path: str | Path) -> dict:
    """Load one stored result file (used by `export`)."""
    return json.loads(Path(path).read_text(encoding="utf-8"))
