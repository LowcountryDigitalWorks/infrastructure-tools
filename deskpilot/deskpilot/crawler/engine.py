"""Bounded, opt-in crawler with SSRF checks on every hop including redirects."""
from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin, urlsplit
from urllib.robotparser import RobotFileParser

from deskpilot.crawler.html_extract import extract_page
from deskpilot.crawler.ssrf import Resolver, assert_safe_url, default_resolver, host_allowed, normalize_url
from deskpilot.errors import DeskPilotError
from deskpilot.http_transport import HttpResponse, HttpTransport, StdlibHttpTransport

USER_AGENT = "DeskPilotCrawler/0.3"
MAX_REDIRECTS = 5


@dataclass(frozen=True)
class CrawlLimits:
    max_pages: int = 10
    max_depth: int = 2
    max_bytes_per_page: int = 524_288
    timeout_seconds: float = 10.0
    per_host_delay_seconds: float = 0.0
    domain_allowlist: tuple[str, ...] = ()
    respect_robots: bool = True
    excerpt_chars: int = 500


@dataclass
class CrawlAudit:
    fetched: int = 0
    blocked: int = 0
    skipped_robots: int = 0
    skipped_allowlist: int = 0
    errors: int = 0
    started_at: float = field(default_factory=time.time)
    finished_at: float = 0.0

    def as_dict(self) -> dict:
        return {
            "fetched": self.fetched,
            "blocked": self.blocked,
            "skipped_robots": self.skipped_robots,
            "skipped_allowlist": self.skipped_allowlist,
            "errors": self.errors,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "elapsed_seconds": round(max(0.0, self.finished_at - self.started_at), 3),
        }


class SafeFetcher:
    def __init__(
        self,
        *,
        transport: HttpTransport | None = None,
        resolver: Resolver | None = None,
        limits: CrawlLimits | None = None,
        clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
    ):
        self.transport = transport or StdlibHttpTransport(user_agent=USER_AGENT)
        self.resolver = resolver or default_resolver
        self.limits = limits or CrawlLimits()
        self.clock = clock or time.time
        self.sleeper = sleeper or time.sleep
        self._last_host_fetch: dict[str, float] = {}
        self._robots: dict[str, RobotFileParser | None] = {}

    def _rate_limit(self, host: str) -> None:
        delay = self.limits.per_host_delay_seconds
        if delay <= 0:
            return
        last = self._last_host_fetch.get(host)
        now = self.clock()
        if last is not None:
            wait = delay - (now - last)
            if wait > 0:
                self.sleeper(wait)
        self._last_host_fetch[host] = self.clock()

    def fetch(self, url: str) -> HttpResponse:
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            safe_url, _addresses = assert_safe_url(current, resolver=self.resolver)
            if not host_allowed(safe_url, self.limits.domain_allowlist):
                raise DeskPilotError("CRAWL_DOMAIN_NOT_ALLOWED")
            host = urlsplit(safe_url).hostname or ""
            self._rate_limit(host)
            response = self.transport.request(
                "GET",
                safe_url,
                headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1"},
                timeout=self.limits.timeout_seconds,
                max_bytes=self.limits.max_bytes_per_page,
            )
            if response.status in {301, 302, 303, 307, 308}:
                location = response.headers.get("location") or response.headers.get("Location")
                if not location:
                    raise DeskPilotError("CRAWL_REDIRECT_INVALID")
                current = urljoin(safe_url, location)
                continue
            return HttpResponse(
                status=response.status,
                headers=response.headers,
                body=response.body[: self.limits.max_bytes_per_page],
                url=safe_url,
            )
        raise DeskPilotError("CRAWL_TOO_MANY_REDIRECTS")

    def robots_allowed(self, url: str) -> bool:
        if not self.limits.respect_robots:
            return True
        parsed = urlsplit(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        parser = self._robots.get(origin)
        if origin not in self._robots:
            parser = self._load_robots(origin)
            self._robots[origin] = parser
        if parser is None:
            return False
        return parser.can_fetch(USER_AGENT, url)

    def _load_robots(self, origin: str) -> RobotFileParser | None:
        robots_url = origin.rstrip("/") + "/robots.txt"
        parser = RobotFileParser()
        try:
            response = self.fetch(robots_url)
        except DeskPilotError:
            return None
        except (ConnectionError, TimeoutError, OSError):
            return None
        if response.status in {401, 403}:
            parser.parse(["User-agent: *", "Disallow: /"])
            return parser
        if 400 <= response.status < 500:
            parser.parse(["User-agent: *", "Allow: /"])
            return parser
        if response.status >= 500:
            return None
        try:
            text = response.body.decode("utf-8", errors="replace")
        except Exception:
            return None
        parser.parse(text.splitlines())
        return parser


def crawl(
    start_url: str,
    *,
    limits: CrawlLimits | None = None,
    transport: HttpTransport | None = None,
    resolver: Resolver | None = None,
    clock: Callable[[], float] | None = None,
    sleeper: Callable[[float], None] | None = None,
) -> dict:
    bound = limits or CrawlLimits()
    fetcher = SafeFetcher(
        transport=transport,
        resolver=resolver,
        limits=bound,
        clock=clock,
        sleeper=sleeper,
    )
    audit = CrawlAudit(started_at=fetcher.clock())
    start_safe, _ = assert_safe_url(start_url, resolver=fetcher.resolver)
    if not host_allowed(start_safe, bound.domain_allowlist):
        raise DeskPilotError("CRAWL_DOMAIN_NOT_ALLOWED")

    queue: deque[tuple[str, int]] = deque([(start_safe, 0)])
    seen: set[str] = set()
    pages: list[dict] = []

    while queue and len(pages) < bound.max_pages:
        url, depth = queue.popleft()
        try:
            normalized = normalize_url(url)
        except DeskPilotError:
            audit.errors += 1
            continue
        if normalized in seen:
            continue
        seen.add(normalized)
        if not host_allowed(normalized, bound.domain_allowlist):
            audit.skipped_allowlist += 1
            continue
        try:
            assert_safe_url(normalized, resolver=fetcher.resolver)
        except DeskPilotError as exc:
            if exc.code == "SSRF_BLOCKED":
                audit.blocked += 1
            else:
                audit.errors += 1
            continue
        if not fetcher.robots_allowed(normalized):
            audit.skipped_robots += 1
            continue
        try:
            response = fetcher.fetch(normalized)
        except DeskPilotError as exc:
            if exc.code == "SSRF_BLOCKED":
                audit.blocked += 1
            else:
                audit.errors += 1
            continue
        except (ConnectionError, TimeoutError, OSError):
            audit.errors += 1
            continue

        content_type = (response.headers.get("content-type") or "").lower()
        html = ""
        extracted = {
            "title": "",
            "meta_description": "",
            "canonical": "",
            "text_excerpt": "",
            "links": [],
        }
        if "html" in content_type or response.body.lstrip()[:15].lower().startswith((b"<!doctype html", b"<html")):
            html = response.body.decode("utf-8", errors="replace")
            extracted = extract_page(html, response.url, excerpt_chars=bound.excerpt_chars)
        page = {
            "url": normalized,
            "final_url": response.url,
            "status": response.status,
            "title": extracted["title"],
            "meta_description": extracted["meta_description"],
            "canonical": extracted["canonical"],
            "text_excerpt": extracted["text_excerpt"],
            "links": extracted["links"],
            "depth": depth,
            "bytes": len(response.body),
        }
        pages.append(page)
        audit.fetched += 1
        if depth >= bound.max_depth:
            continue
        for link in extracted["links"]:
            if link not in seen:
                queue.append((link, depth + 1))

    audit.finished_at = fetcher.clock()
    pages.sort(key=lambda item: (item["depth"], item["url"]))
    return {
        "start_url": start_safe,
        "pages": pages,
        "audit": audit.as_dict(),
        "limits": {
            "max_pages": bound.max_pages,
            "max_depth": bound.max_depth,
            "max_bytes_per_page": bound.max_bytes_per_page,
            "timeout_seconds": bound.timeout_seconds,
            "per_host_delay_seconds": bound.per_host_delay_seconds,
            "domain_allowlist": list(bound.domain_allowlist),
            "respect_robots": bound.respect_robots,
        },
    }
