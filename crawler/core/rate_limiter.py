#!/usr/bin/env python3
"""Per-host rate limiting for gravyard crawler tools.

One shared limiter per run keeps requests to the same host spaced out:

- ``RateLimiter(delay)`` — default minimum seconds between requests to a host
- ``set_delay(host, seconds)`` — raise the delay for one host (e.g. a
  robots.txt Crawl-delay)
- ``wait(host)`` — block until the host may be hit again, return the sleep

Thread-safe so an async/threaded engine can share one limiter later.
"""
from __future__ import annotations

import threading
import time


class RateLimiter:
    def __init__(self, default_delay: float = 0.5):
        self.default_delay = max(0.0, float(default_delay))
        self._delays: dict[str, float] = {}
        self._next_ok: dict[str, float] = {}
        self._lock = threading.Lock()

    def set_delay(self, host: str, seconds: float | None) -> None:
        """Raise (never lower) the minimum interval for one host."""
        if seconds is None:
            return
        seconds = max(0.0, float(seconds))
        host = host.lower()
        with self._lock:
            self._delays[host] = max(self._delays.get(host, 0.0), seconds)

    def delay_for(self, host: str) -> float:
        with self._lock:
            return self._delays.get(host.lower(), self.default_delay)

    def wait(self, host: str) -> float:
        """Sleep until `host` may be requested again; returns seconds slept."""
        host = host.lower()
        with self._lock:
            delay = self._delays.get(host, self.default_delay)
            now = time.monotonic()
            ready = self._next_ok.get(host, 0.0)
            sleep_for = max(0.0, ready - now) if ready else 0.0
            self._next_ok[host] = now + sleep_for + delay
        if sleep_for > 0:
            time.sleep(sleep_for)
        return sleep_for

    def reset(self) -> None:
        with self._lock:
            self._delays.clear()
            self._next_ok.clear()
