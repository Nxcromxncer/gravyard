#!/usr/bin/env python3
"""Scope control for gravyard crawler tools.

The crawler must never wander: every URL is checked against the seed
targets before a request is made. This module owns the rules:

- only http/https URLs are crawlable (mailto:, javascript:, data: ... no)
- in-scope means the URL's registrable domain matches a seed's registrable
  domain (subdomains included) — or exactly the seed host in strict mode
- private/loopback/link-local targets (127.0.0.1, 10.x, 192.168.x, ::1,
  *.local ...) are refused unless ``allow_private`` is set — a crawler that
  follows links has no business poking internal infrastructure (SSRF guard)

``registrable_domain`` is best-effort: tldextract when installed, otherwise
a builtin list of common two-part suffixes (co.uk, com.au, ...) plus a
last-label-pair fallback.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

# Common two-part public suffixes for the offline fallback (subset; install
# tldextract for the full Public Suffix List).
TWO_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "sch.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "co.in", "net.in", "org.in", "firm.in", "ac.in", "gov.in",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br", "gov.br",
    "co.za", "org.za", "web.za", "net.za", "gov.za",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.mx", "org.mx", "net.mx",
    "com.ar", "com.tr", "com.sg", "com.hk", "co.kr", "co.il",
    "com.pl", "co.id", "com.my", "com.ph", "com.vn", "com.ua",
    "github.io", "gitlab.io", "herokuapp.com", "netlify.app",
    "vercel.app", "pages.dev", "web.app", "firebaseapp.com",
    "appspot.com", "azurewebsites.net", "cloudfront.net",
    "amazonaws.com", "elasticbeanstalk.com",
}

PRIVATE_HOST_RE = re.compile(
    r"^(localhost$|.*\.local$|.*\.internal$|.*\.lan$|.*\.home\.arpa$|.*\.localhost$)",
    re.IGNORECASE,
)


def _suffix_set() -> set | None:
    """Full Public Suffix List when tldextract is installed, else None."""
    try:
        import tldextract  # optional extra
    except ModuleNotFoundError:
        return None
    extract = tldextract.TLDExtract(suffix_list_urls=())  # offline snapshot
    return set(extract.tlds) if hasattr(extract, "tlds") else None


_SUFFIXES: set | None | str = "unset"


def _two_part_suffix(host: str) -> str | None:
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(parts[-2:])
    return None


def registrable_domain(host: str) -> str:
    """Reduce a hostname to its registrable domain (best effort, offline)."""
    host = (host or "").lower().rstrip(".")
    if not host or re.fullmatch(r"[0-9.:]+", host):  # IP literal
        return host
    global _SUFFIXES
    if _SUFFIXES == "unset":
        _SUFFIXES = _suffix_set()  # None when tldextract missing
    parts = host.split(".")
    if _SUFFIXES:
        for i in range(len(parts) - 1):
            candidate = ".".join(parts[i:])
            if candidate in _SUFFIXES:
                return ".".join(parts[max(0, i - 1):]) if i > 0 else candidate
        # no known suffix match — fall through to heuristic
    two = _two_part_suffix(host)
    if two:
        return ".".join(parts[-3:]) if len(parts) >= 3 else host
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def ip_is_private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved


def host_is_private(host: str, *, resolve: bool = True) -> bool:
    """True for loopback/private/link-local hosts — by name or resolved IP."""
    host = (host or "").lower().rstrip(".")
    if not host:
        return True
    if host in ("localhost",) or PRIVATE_HOST_RE.match(host):
        return True
    if re.fullmatch(r"[0-9.]+", host):
        return ip_is_private(host)
    if ":" in host:  # IPv6 literal
        return ip_is_private(host)
    if not resolve:
        return False
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False  # unresolvable — the request will fail on its own
    for info in infos:
        if ip_is_private(info[4][0]):
            return True
    return False


class ScopeManager:
    """Decides whether a URL may be requested."""

    def __init__(
        self,
        seed_urls: str | list[str],
        *,
        include_subdomains: bool = False,
        allow_private: bool = False,
        allow_offline: bool = False,
    ):
        if isinstance(seed_urls, str):
            seed_urls = [seed_urls]
        self.include_subdomains = include_subdomains
        self.allow_private = allow_private
        self.allow_offline = allow_offline  # test hook: skip DNS resolution
        self.seed_hosts: set[str] = set()
        self.domains: set[str] = set()
        for seed in seed_urls:
            parsed = urlparse(seed if "://" in seed else f"https://{seed}")
            host = (parsed.hostname or "").lower()
            if host:
                self.seed_hosts.add(host)
                self.domains.add(registrable_domain(host))
        self._private_cache: dict[str, bool] = {}

    def allows(self, url: str) -> tuple[bool, str]:
        """Return (allowed, reason). Reason is empty when allowed."""
        try:
            parsed = urlparse(url)
        except ValueError:
            return False, "unparseable URL"
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            return False, f"non-crawlable scheme: {scheme or '(none)'}"
        host = (parsed.hostname or "").lower()
        if not host:
            return False, "no hostname"
        if not self.allow_private:
            cached = self._private_cache.get(host)
            private = cached if cached is not None else host_is_private(
                host, resolve=not self.allow_offline
            )
            self._private_cache[host] = private
            if private:
                return False, "private/internal address refused (SSRF guard)"
        if host in self.seed_hosts:
            return True, ""
        if self.include_subdomains and registrable_domain(host) in self.domains:
            return True, ""
        return False, "out of scope"
