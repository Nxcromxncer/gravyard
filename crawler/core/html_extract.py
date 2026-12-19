#!/usr/bin/env python3
"""HTML parsing for gravyard crawler tools — one extraction shape, two engines.

BeautifulSoup4 (the ``crawler`` extra) is used when available; a stdlib
HTMLParser fallback covers the rest so tools still run with zero deps.
Both engines feed ``extract_page``:

    {"title", "generator", "metas", "links": [{href, text, rel}],
     "scripts", "stylesheets", "images", "iframes", "mailtos", "text"}

URLs are returned exactly as written in the HTML — resolution against the
page URL is the caller's job (``resolve_urls`` here).

Also: ``html_to_text`` for diffing (wayback-diff, change-monitor) and
``strip_page`` helpers used by the extractors.
"""
from __future__ import annotations

import re
from html import unescape
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

try:
    from bs4 import BeautifulSoup  # optional extra (crawler)
except ModuleNotFoundError:  # pragma: no cover - exercised via fallback
    BeautifulSoup = None

_ENGINE = "bs4" if BeautifulSoup else "stdlib"
SKIP_URL_SCHEMES = ("mailto:", "tel:", "javascript:", "data:", "ftp:")


def parsing_engine() -> str:
    return _ENGINE


def _clean(value: str | None) -> str:
    return (value or "").strip()


def _bs4_extract(html: str) -> dict:
    soup = BeautifulSoup(html, "html.parser")
    links = []
    for tag in soup.find_all("a", href=True):
        links.append({
            "href": _clean(tag.get("href")),
            "text": _clean(tag.get_text(" ", strip=True))[:200],
            "rel": " ".join(tag.get("rel") or []),
        })
    scripts = [_clean(t.get("src")) for t in soup.find_all("script", src=True)]
    stylesheets = [_clean(t.get("href")) for t in soup.find_all("link", rel="stylesheet")]
    images = [_clean(t.get("src")) for t in soup.find_all("img", src=True)]
    iframes = [_clean(t.get("src")) for t in soup.find_all("iframe", src=True)]
    mailtos = [_clean(t["href"]).split("?", 1)[0]
               for t in soup.find_all("a", href=True) if t["href"].lower().startswith("mailto:")]
    metas, generator = {}, ""
    for tag in soup.find_all("meta"):
        name = _clean(tag.get("name") or tag.get("property")).lower()
        content = _clean(tag.get("content"))
        if name and content:
            metas[name] = content
            if name == "generator":
                generator = content
    title = _clean(soup.title.get_text()) if soup.title else ""
    return {
        "title": title,
        "generator": generator,
        "metas": metas,
        "links": links,
        "scripts": scripts,
        "stylesheets": stylesheets,
        "images": images,
        "iframes": iframes,
        "mailtos": mailtos,
        "text": _bs4_text(soup),
    }


def _bs4_text(soup) -> str:
    for tag in soup(["script", "style", "noscript", "template"]):
        tag.decompose()
    return re.sub(r"\s+", " ", soup.get_text(" ")).strip()


class _FallbackParser(HTMLParser):
    """Stdlib extraction for pages when BeautifulSoup is unavailable."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out = {
            "title": "", "generator": "", "metas": {}, "links": [],
            "scripts": [], "stylesheets": [], "images": [], "iframes": [],
            "mailtos": [], "text": "",
        }
        self._in_title = False
        self._in_skip = 0
        self._link_text: list[str] = []
        self._link: dict | None = None

    def handle_starttag(self, tag, attrs):
        attrs = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("script", "style", "noscript", "template"):
            self._in_skip += 1
        if tag == "title" and not self._in_skip:
            self._in_title = True
        elif tag == "meta":
            name = _clean(attrs.get("name") or attrs.get("property")).lower()
            content = _clean(attrs.get("content"))
            if name and content:
                self.out["metas"][name] = content
                if name == "generator":
                    self.out["generator"] = content
        elif tag == "a" and "href" in attrs and not self._in_skip:
            href = _clean(attrs["href"])
            if href.lower().startswith("mailto:"):
                self.out["mailtos"].append(href.split("?", 1)[0])
            else:
                self._link = {"href": href, "text": "", "rel": attrs.get("rel", "")}
                self._link_text = []
        elif tag == "script" and attrs.get("src"):
            self.out["scripts"].append(_clean(attrs["src"]))
        elif tag == "link" and "stylesheet" in attrs.get("rel", "").lower() and attrs.get("href"):
            self.out["stylesheets"].append(_clean(attrs["href"]))
        elif tag == "img" and attrs.get("src"):
            self.out["images"].append(_clean(attrs["src"]))
        elif tag == "iframe" and attrs.get("src"):
            self.out["iframes"].append(_clean(attrs["src"]))

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript", "template") and self._in_skip:
            self._in_skip -= 1
        if tag == "title":
            self._in_title = False
        if tag == "a" and self._link is not None:
            self._link["text"] = _clean(unescape(" ".join(self._link_text)))[:200]
            self.out["links"].append(self._link)
            self._link = None

    def handle_data(self, data):
        if self._in_title:
            self.out["title"] += data
        elif self._link is not None:
            self._link_text.append(data)
        elif not self._in_skip:
            self.out["text"] += data + " "

    def close(self):
        super().close()
        self.out["title"] = _clean(unescape(self.out["title"]))
        self.out["text"] = re.sub(r"\s+", " ", self.out["text"]).strip()


def _stdlib_extract(html: str) -> dict:
    parser = _FallbackParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        pass
    return parser.out


def extract_page(html: str) -> dict:
    """Parse an HTML document into the shared extraction shape."""
    if BeautifulSoup is not None:
        try:
            return _bs4_extract(html)
        except Exception:
            pass
    return _stdlib_extract(html)


def html_to_text(html: str) -> str:
    """Tag-stripped text for change detection and diffing."""
    return extract_page(html)["text"]


def resolve_urls(raw_urls: list[str], base_url: str) -> list[str]:
    """Resolve raw hrefs/srcs against the page URL; keep http(s) only."""
    out = []
    for raw in raw_urls:
        if not raw or raw.lower().startswith(SKIP_URL_SCHEMES):
            continue
        absolute = urljoin(base_url, raw.strip())
        if urlparse(absolute).scheme in ("http", "https"):
            out.append(absolute)
    return out


def is_html_content_type(content_type: str) -> bool:
    return content_type.lower().startswith("text/html") or \
        content_type.lower().startswith("application/xhtml")
