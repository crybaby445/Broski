"""Lightweight product/version and HTML link extraction helpers for adapters."""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")
_LINK_RE = re.compile(
    r"""(?:href|action|src)\s*=\s*["']([^"'#]+)""", re.IGNORECASE
)
_PRODUCT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"apache\s+tomcat(?:\s*/?\s*(\d+(?:\.\d+)*))?", re.I), "Apache Tomcat"),
    (re.compile(r"\btomcat(?:\s+server)?\s*/?\s*(\d+(?:\.\d+)*)?", re.I), "Apache Tomcat"),
    (re.compile(r"\bnginx(?:\s*/?\s*(\d+(?:\.\d+)*))?", re.I), "nginx"),
    (re.compile(r"\b(?:apache\s+)?httpd(?:\s*/?\s*(\d+(?:\.\d+)*))?", re.I), "Apache HTTP Server"),
    (re.compile(r"\bapache\s*/?\s*(\d+(?:\.\d+)*)", re.I), "Apache HTTP Server"),
    (re.compile(r"\bopenresty(?:\s*/?\s*(\d+(?:\.\d+)*))?", re.I), "OpenResty"),
    (re.compile(r"\biis(?:\s*/?\s*(\d+(?:\.\d+)*))?", re.I), "Microsoft IIS"),
    (re.compile(r"\bjetty(?:\s*/?\s*(\d+(?:\.\d+)*))?", re.I), "Eclipse Jetty"),
    (re.compile(r"\bwildfly(?:\s*/?\s*(\d+(?:\.\d+)*))?", re.I), "WildFly"),
)


def extract_title(body: str) -> str | None:
    match = _TITLE_RE.search(body or "")
    if not match:
        return None
    title = _TAG_RE.sub("", match.group(1))
    title = " ".join(title.split())
    return title[:512] or None


def derive_product_version(*texts: str | None) -> tuple[str | None, str | None]:
    combined = "\n".join(text for text in texts if text).strip()
    if not combined:
        return None, None
    for pattern, product in _PRODUCT_PATTERNS:
        match = pattern.search(combined)
        if match:
            version = match.group(1) if match.groups() and match.group(1) else None
            return product, version
    return None, None


def extract_links(base_url: str, body: str, *, limit: int = 50) -> list[dict[str, str]]:
    links: list[dict[str, str]] = []
    seen: set[str] = set()
    for match in _LINK_RE.finditer(body or ""):
        raw = match.group(1).strip()
        if not raw or raw.startswith(("#", "javascript:", "mailto:", "data:")):
            continue
        absolute = urljoin(base_url, raw)
        parts = urlsplit(absolute)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            continue
        clean = absolute.split("#", 1)[0]
        if clean in seen:
            continue
        seen.add(clean)
        links.append({"url": clean, "path": parts.path or "/"})
        if len(links) >= limit:
            break
    return links
