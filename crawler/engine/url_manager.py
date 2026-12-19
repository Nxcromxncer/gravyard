#!/usr/bin/env python3
"""URL bookkeeping for the crawler engine: normalization + BFS/DFS frontiers.

``normalize`` canonicalizes URLs so the seen-set dedupes properly (fragment
stripped, scheme/host lower-cased, default port dropped). Frontiers decide
traversal order: a FIFO deque for BFS, a LIFO stack for DFS (children are
pushed reversed so the page's first link is explored first).
"""
from __future__ import annotations

from collections import deque
from urllib.parse import urljoin, urlparse, urlunparse

NON_RESOURCE_SCHEMES = ("mailto:", "tel:", "javascript:", "data:", "ftp:",
                        "file:", "sms:", "about:")

DEFAULT_PORTS = {"http": 80, "https": 443}


def normalize(url: str, base_url: str = "") -> str | None:
    """Canonical form of `url` (resolved against base_url), or None if not
    a crawlable http(s) URL."""
    raw = (url or "").strip()
    if not raw or raw.lower().startswith(NON_RESOURCE_SCHEMES):
        return None
    if base_url and "://" not in raw:
        raw = urljoin(base_url, raw)
    if "://" not in raw:
        return None
    try:
        parsed = urlparse(raw)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return None
    host = parsed.hostname.lower()
    try:
        port = parsed.port
    except ValueError:
        return None
    netloc = host if port in (None, DEFAULT_PORTS.get(scheme)) else f"{host}:{port}"
    path = parsed.path or "/"
    return urlunparse((scheme, netloc, path, "", parsed.query, ""))


class BfsFrontier:
    """FIFO — explore level by level (default)."""

    def __init__(self):
        self._items: deque = deque()

    def add(self, url: str, depth: int) -> None:
        self._items.append((url, depth))

    def pop(self) -> tuple[str, int] | None:
        return self._items.popleft() if self._items else None

    def __len__(self):
        return len(self._items)


class DfsFrontier:
    """LIFO — follow the first link as deep as possible before backtracking."""

    def __init__(self):
        self._items: list = []

    def add(self, url: str, depth: int) -> None:
        self._items.append((url, depth))

    def add_many(self, urls: list[str], depth: int) -> None:
        self._items.extend((u, depth) for u in reversed(urls))

    def pop(self) -> tuple[str, int] | None:
        return self._items.pop() if self._items else None

    def __len__(self):
        return len(self._items)
