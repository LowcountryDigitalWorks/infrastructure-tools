"""Deterministic HTML extraction using the standard library parser."""
from __future__ import annotations

from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from deskpilot.crawler.ssrf import normalize_url
from deskpilot.errors import DeskPilotError


class _PageParser(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.title_parts: list[str] = []
        self.in_title = False
        self.in_script = False
        self.in_style = False
        self.meta_description = ""
        self.canonical = ""
        self.links: list[str] = []
        self.text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        mapping = {key.lower(): (value or "") for key, value in attrs}
        lowered = tag.lower()
        if lowered == "title":
            self.in_title = True
        elif lowered == "script":
            self.in_script = True
        elif lowered in {"style", "noscript"}:
            self.in_style = True
        elif lowered == "meta":
            name = mapping.get("name", "").lower()
            prop = mapping.get("property", "").lower()
            if name == "description" or prop == "og:description":
                content = mapping.get("content", "").strip()
                if content and not self.meta_description:
                    self.meta_description = content
        elif lowered == "link" and mapping.get("rel", "").lower() == "canonical":
            href = mapping.get("href", "").strip()
            if href:
                self.canonical = urljoin(self.base_url, href)
        elif lowered == "a":
            href = mapping.get("href", "").strip()
            if href:
                absolute = urljoin(self.base_url, href)
                parsed = urlsplit(absolute)
                if parsed.scheme in {"http", "https"} and parsed.hostname:
                    try:
                        self.links.append(normalize_url(absolute))
                    except DeskPilotError:
                        return

    def handle_endtag(self, tag: str) -> None:
        lowered = tag.lower()
        if lowered == "title":
            self.in_title = False
        elif lowered == "script":
            self.in_script = False
        elif lowered in {"style", "noscript"}:
            self.in_style = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)
            return
        if self.in_script or self.in_style:
            return
        text = " ".join(data.split())
        if text:
            self.text_parts.append(text)


def extract_page(html: str, base_url: str, *, excerpt_chars: int = 500) -> dict:
    parser = _PageParser(base_url)
    parser.feed(html)
    parser.close()
    title = " ".join("".join(parser.title_parts).split())
    text = " ".join(parser.text_parts)
    excerpt = text[:excerpt_chars]
    unique_links = list(dict.fromkeys(parser.links))
    unique_links.sort()
    canonical = ""
    if parser.canonical:
        try:
            canonical = normalize_url(parser.canonical)
        except DeskPilotError:
            canonical = parser.canonical
    return {
        "title": title,
        "meta_description": parser.meta_description,
        "canonical": canonical,
        "text_excerpt": excerpt,
        "links": unique_links,
    }
