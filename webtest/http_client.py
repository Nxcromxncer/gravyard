"""Shared HTTP client for gravyard webtest tools (stdlib urllib, no deps).

Every tool goes through ``request()`` so behaviour is consistent:

- HTTP 3xx/4xx/5xx are returned as normal Response objects, never raised
- redirects are NOT followed by default (audit tools need to see them)
- all response header keys are lower-cased; repeated Set-Cookie headers are
  preserved as a list
- ``insecure=True`` disables certificate verification (lab servers only)
"""

from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

USER_AGENT = "gravyard-webtest/0.1"


@dataclass
class Response:
    url: str
    status: int
    reason: str
    headers: dict = field(default_factory=dict)
    set_cookies: list = field(default_factory=list)
    body: bytes = b""
    elapsed: float = 0.0

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # leave the 3xx for the caller to inspect


_OPENERS: dict = {}


def _opener(follow: bool, insecure: bool) -> urllib.request.OpenerDirector:
    key = (follow, insecure)
    if key not in _OPENERS:
        handlers: list = []
        if not follow:
            handlers.append(_NoRedirect())
        if insecure:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=context))
        _OPENERS[key] = urllib.request.build_opener(*handlers)
    return _OPENERS[key]


def request(
    url: str,
    method: str = "GET",
    headers: dict | None = None,
    data: bytes | str | None = None,
    timeout: float = 10.0,
    insecure: bool = False,
    follow: bool = False,
) -> Response:
    """Perform one HTTP request and normalize the response.

    Raises ConnectionError (builtin) when the target is unreachable.
    """
    if isinstance(data, str):
        data = data.encode("utf-8")
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"User-Agent": USER_AGENT, **(headers or {})},
    )
    started = time.monotonic()
    try:
        with _opener(follow, insecure).open(req, timeout=timeout) as resp:
            body, status, reason = resp.read(), resp.status, resp.reason
            final_url, hdrs = resp.geturl(), resp.headers
    except urllib.error.HTTPError as err:
        body, status, reason = err.read(), err.code, err.reason
        hdrs = err.headers
        final_url = err.geturl() if hasattr(err, "geturl") else url
    except urllib.error.URLError as exc:
        raise ConnectionError(f"{url}: {exc.reason}") from exc
    except OSError as exc:  # includes ConnectionError, timeouts
        raise ConnectionError(f"{url}: {exc}") from exc
    hdrs = hdrs or {}
    return Response(
        url=final_url,
        status=status,
        reason=reason,
        headers={k.lower(): v for k, v in hdrs.items()},
        set_cookies=hdrs.get_all("Set-Cookie") or [],
        body=body,
        elapsed=time.monotonic() - started,
    )
