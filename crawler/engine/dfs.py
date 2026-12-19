#!/usr/bin/env python3
"""DFS traversal for the gravyard crawler — same engine, stack frontier.

Depth-first follows the first link as deep as the depth budget allows
before backtracking. Useful for chasing deep chains (docs trees, topic
hubs) without flooding the queue with a wide first level.

Examples:
    gravyard crawler crawl https://in-scope.example --mode dfs
    python crawler/engine/dfs.py https://localhost:8000 --depth 4 --json
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from crawler.engine import crawler as engine


def crawl_dfs(url: str, **kwargs) -> dict:
    return engine.collect_crawl(url, mode="dfs", **kwargs)


def main(argv: list[str] | None = None) -> int:
    argv = list(argv or sys.argv[1:])
    argv = ["--mode", "dfs", *argv]
    return engine.main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
