#!/usr/bin/env python3
"""robots.txt support for the gravyard crawler engine.

Fetches and parses robots.txt once per site; the crawler consults it for

- ``can_fetch(url, user_agent)`` — RFC 9309-style matching: the most
  specific (longest) matching path wins, Allow beats Disallow on ties
- ``crawl_delay(user_agent)`` — honoured by the shared rate limiter
- ``sitemaps()`` — declared sitemap URLs

A missing robots.txt means "crawl allowed" (found=False); a parse problem
degrades to allow-all rather than blocking the crawler.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlparse

from crawler.core.request_manager import RequestManager

DEFAULT_UA_TOKEN = "gravyard-crawler"


@dataclass
class RuleGroup:
    agents: list[str] = field(default_factory=list)
    allow: list[str] = field(default_factory=list)
    disallow: list[str] = field(default_factory=list)
    crawl_delay: float | None = None


def parse_robots(text: str) -> list[RuleGroup]:
    groups: list[RuleGroup] = []
    current: RuleGroup | None = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        field_name, _, value = line.partition(":")
        field_name, value = field_name.strip().lower(), value.strip()
        if field_name == "user-agent":
            if current is not None and not current.allow and not current.disallow:
                current.agents.append(value.lower())
            else:
                current = RuleGroup(agents=[value.lower()])
                groups.append(current)
        elif field_name in ("allow", "disallow") and current is not None:
            (current.allow if field_name == "allow" else current.disallow).append(value)
        elif field_name == "crawl-delay" and current is not None:
            try:
                current.crawl_delay = max(current.crawl_delay or 0.0, float(value))
            except ValueError:
                pass
    return groups


class Robots:
    def __init__(self, text: str | None = None, url: str | None = None,
                 found: bool = False):
        self.url = url
        self.found = found
        self.groups = parse_robots(text) if text else []
        self.sitemap_urls = []
        if text:
            for line in text.splitlines():
                line = line.split("#", 1)[0].strip()
                if line.lower().startswith("sitemap:"):
                    self.sitemap_urls.append(line.split(":", 1)[1].strip())

    def _group_for(self, user_agent: str) -> RuleGroup | None:
        token = (user_agent or "*").lower().split("/")[0].strip()
        best: RuleGroup | None = None
        best_len = -1
        for group in self.groups:
            for agent in group.agents:
                if agent == "*" and best is None:
                    continue  # wildcard only wins when nothing more specific matches
                if agent != "*" and token.startswith(agent):
                    if len(agent) > best_len:
                        best, best_len = group, len(agent)
        if best is None:
            for group in self.groups:
                if "*" in group.agents:
                    return group
        return best

    def can_fetch(self, url: str, user_agent: str = DEFAULT_UA_TOKEN) -> bool:
        group = self._group_for(user_agent)
        if group is None:
            return True
        path = urlparse(url).path or "/"
        if urlparse(url).query:
            path += "?" + urlparse(url).query
        best_len, best_allow = 0, True
        for directive, allowed in ((group.allow, True), (group.disallow, False)):
            for rule in directive:
                if rule == "":
                    continue  # "Disallow:" (empty) explicitly allows all
                if path.startswith(rule) and len(rule) > best_len:
                    best_len, best_allow = len(rule), allowed
        return best_allow

    def crawl_delay(self, user_agent: str = DEFAULT_UA_TOKEN) -> float | None:
        group = self._group_for(user_agent)
        return group.crawl_delay if group else None

    def to_record(self) -> dict:
        return {
            "found": self.found,
            "url": self.url,
            "groups": len(self.groups),
            "sitemaps": self.sitemap_urls,
        }


def fetch_robots(base_url: str, request_manager: RequestManager) -> Robots:
    """Fetch <base>/robots.txt; never raises."""
    base = base_url.rstrip("/")
    url = f"{base}/robots.txt"
    response = request_manager.get(url)
    if not response.ok:
        return Robots(None, url, found=False)
    first_line = response.text[:200].lower()
    if "<html" in first_line or "<!doctype" in first_line:
        return Robots(None, url, found=False)  # soft-404 page
    return Robots(response.text, url, found=True)
