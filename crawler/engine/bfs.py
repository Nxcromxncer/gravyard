#!/usr/bin/env python3
"""BFS traversal for the gravyard crawler — same engine, queue frontier.

Breadth-first explores level by level: the seed, then every page it links
to, then everything those link to. Best default for a bounded site survey.

Examples:
    gravyard crawler crawl https://in-scope.example --mode bfs
    python crawler/engine/bfs.py https://localhost:8000 --depth 2 --json
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from crawler.engine import crawler as engine


def crawl_bfs(url: str, **kwargs) -> dict:
    return engine.collect_crawl(url, mode="bfs", **kwargs)


def main(argv: list[str] | None = None) -> int:
    argv = list(argv or sys.argv[1:])
    argv = ["--mode", "bfs", *argv]
    return engine.main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
