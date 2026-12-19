#!/usr/bin/env python3
"""Shared HTTP client for gravyard crawler tools (requests-based).

Every network call goes through ``RequestManager.get`` so behaviour is
consistent across all crawler tools:

- per-host rate limiting (RateLimiter) before every request
- scope checking on every hop — redirects are followed manually so a link
  cannot silently bounce the crawler out of scope
- bounded response bodies (max_bytes) and bounded retries with backoff
- HTTP errors are returned as normal FetchResult records, never raised —
  network failures set ``error`` instead

Deps: requests (the ``crawler`` extra). Individual tools may pass their own
user agent; the default is overridable via gravyard.toml ``[crawler]
user_agent``.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse as url_parse

import requests

from core.config import get_setting
from core.output import warn

from crawler.core.rate_limiter import RateLimiter
from crawler.core.scope_manager import ScopeManager

DEFAULT_USER_AGENT = (
    "gravyard-crawler/0.1 (authorized-use toolkit; see SCOPE.md)"
)
MAX_REDIRECTS = 6
RETRY_STATUSES = {429, 500, 502, 503, 504}


def default_user_agent() -> str:
    return str(get_setting("crawler", "user_agent", DEFAULT_USER_AGENT))


@dataclass
class FetchResult:
    requested_url: str
    url: str = ""                # final URL after redirects
    status: int = 0
    reason: str = ""
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    elapsed: float = 0.0
    error: str | None = None
    redirects: list = field(default_factory=list)  # [(status, location)]

    @property
    def ok(self) -> bool:
        return self.error is None and self.status == 200

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self):
        """Parse the body as JSON (raises ValueError like requests)."""
        return json.loads(self.body.decode("utf-8"))

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def content_type(self) -> str:
        return self.header("content-type").split(";")[0].strip().lower()

    def to_record(self) -> dict:
        return {
            "url": self.url or self.requested_url,
            "status": self.status,
            "content_type": self.content_type(),
            "length": len(self.body),
            "elapsed_ms": round(self.elapsed * 1000, 1),
            "error": self.error,
        }


class RequestManager:
    def __init__(
        self,
        *,
        timeout: float = 15.0,
        delay: float = 0.5,
        max_retries: int = 1,
        max_bytes: int = 5 * 1024 * 1024,
        user_agent: str | None = None,
        verify: bool = True,
        scope: ScopeManager | None = None,
        limiter: RateLimiter | None = None,
    ):
        self.timeout = timeout
        self.max_retries = max_retries
        self.max_bytes = max_bytes
        self.verify = verify
        self.scope = scope
        self.limiter = limiter or RateLimiter(delay)
        self.session = requests.Session()
        self.session.headers["User-Agent"] = user_agent or default_user_agent()
        self.session.headers["Accept-Language"] = "en"

    # -- internals ---------------------------------------------------------

    def _scope_block(self, url: str) -> str | None:
        if self.scope is None:
            return None
        allowed, reason = self.scope.allows(url)
        return None if allowed else reason

    def _read_body(self, response) -> bytes:
        chunks, size = [], 0
        for chunk in response.iter_content(chunk_size=65536):
            chunks.append(chunk)
            size += len(chunk)
            if size >= self.max_bytes:
                chunks.append(b"\n...[truncated]")
                break
        return b"".join(chunks)

    def _attempt(self, url: str, headers: dict | None) -> tuple[FetchResult, bool]:
        """One redirect-following chain. Returns (result, retryable)."""
        result = FetchResult(requested_url=url)
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            block = self._scope_block(current)
            if block:
                result.error = f"scope: {block}"
                result.status = 0
                return result, False
            self.limiter.wait(url_parse(current).hostname or "")
            started = time.monotonic()
            try:
                response = self.session.get(
                    current, headers=headers, timeout=self.timeout,
                    allow_redirects=False, stream=True, verify=self.verify,
                )
            except requests.RequestException as exc:
                result.error = str(exc) or exc.__class__.__name__
                result.elapsed = time.monotonic() - started
                return result, True
            result.elapsed += time.monotonic() - started
            result.status = response.status_code
            result.reason = response.reason
            result.url = current
            result.headers = {k.lower(): v for k, v in response.headers.items()}
            if response.is_redirect or response.is_permanent_redirect:
                location = response.headers.get("Location", "")
                response.close()
                if not location:
                    result.error = "redirect without Location header"
                    return result, False
                result.redirects.append((response.status_code, location))
                current = urljoin(current, location)
                continue
            result.body = self._read_body(response)
            response.close()
            return result, response.status_code in RETRY_STATUSES
        result.error = f"too many redirects (>{MAX_REDIRECTS})"
        return result, False

    # -- public ------------------------------------------------------------

    def get(self, url: str, headers: dict | None = None) -> FetchResult:
        """GET a URL with rate limit, scope check, redirects and retries."""
        last = FetchResult(requested_url=url, error="not attempted")
        for attempt in range(self.max_retries + 1):
            last, retryable = self._attempt(url, headers)
            if not retryable:
                return last
            if attempt < self.max_retries:
                backoff = min(8.0, 0.5 * (2 ** attempt))
                warn(f"retrying {url} in {backoff:.0f}s ({last.error or last.status})")
                time.sleep(backoff)
        return last

    def head(self, url: str) -> FetchResult:
        block = self._scope_block(url)
        if block:
            return FetchResult(requested_url=url, error=f"scope: {block}")
        self.limiter.wait(url_parse(url).hostname or "")
        started = time.monotonic()
        try:
            response = self.session.head(
                url, timeout=self.timeout, allow_redirects=True, verify=self.verify
            )
        except requests.RequestException as exc:
            return FetchResult(
                requested_url=url, error=str(exc) or exc.__class__.__name__,
                elapsed=time.monotonic() - started,
            )
        return FetchResult(
            requested_url=url, url=response.url, status=response.status_code,
            reason=response.reason,
            headers={k.lower(): v for k, v in response.headers.items()},
            elapsed=time.monotonic() - started,
        )

    def close(self) -> None:
        self.session.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
