"""DeskPilot tool wrapper for the bounded crawler."""
from __future__ import annotations

from deskpilot.crawler.engine import CrawlLimits, crawl
from deskpilot.crawler.ssrf import Resolver
from deskpilot.errors import DeskPilotError
from deskpilot.http_transport import HttpTransport

TOOL_NAME = "deskpilot_crawl"
TOOL_SCHEMA = {
    "name": TOOL_NAME,
    "description": (
        "Opt-in bounded crawl of allowlisted public http(s) pages. "
        "SSRF protections block loopback, private, link-local, and metadata addresses, "
        "including on redirects. Honors robots.txt and returns structured page records."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "url": {"type": "string"},
            "max_pages": {"type": "integer", "minimum": 1, "maximum": 50},
            "max_depth": {"type": "integer", "minimum": 0, "maximum": 5},
            "max_bytes_per_page": {"type": "integer", "minimum": 1024, "maximum": 2_097_152},
            "timeout_seconds": {"type": "number", "minimum": 1, "maximum": 30},
            "per_host_delay_seconds": {"type": "number", "minimum": 0, "maximum": 10},
            "domain_allowlist": {"type": "array", "items": {"type": "string"}},
            "respect_robots": {"type": "boolean"},
        },
        "required": ["url"],
        "additionalProperties": False,
    },
    "annotations": {
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True,
    },
}


def _int_arg(arguments: dict, name: str, default: int, *, minimum: int, maximum: int) -> int:
    raw = arguments.get(name, default)
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise DeskPilotError("CRAWL_ARGUMENT_INVALID")
    if raw < minimum or raw > maximum:
        raise DeskPilotError("CRAWL_ARGUMENT_INVALID")
    return raw


def _float_arg(arguments: dict, name: str, default: float, *, minimum: float, maximum: float) -> float:
    raw = arguments.get(name, default)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise DeskPilotError("CRAWL_ARGUMENT_INVALID")
    value = float(raw)
    if value < minimum or value > maximum:
        raise DeskPilotError("CRAWL_ARGUMENT_INVALID")
    return value


def run_crawl_tool(
    arguments: dict,
    *,
    transport: HttpTransport | None = None,
    resolver: Resolver | None = None,
) -> dict:
    if not isinstance(arguments, dict):
        raise DeskPilotError("CRAWL_ARGUMENT_INVALID")
    url = arguments.get("url")
    if not isinstance(url, str) or not url.strip():
        raise DeskPilotError("CRAWL_URL_INVALID")
    allowlist_raw = arguments.get("domain_allowlist") or []
    if not isinstance(allowlist_raw, list) or any(not isinstance(item, str) for item in allowlist_raw):
        raise DeskPilotError("CRAWL_ARGUMENT_INVALID")
    respect_robots = arguments.get("respect_robots", True)
    if not isinstance(respect_robots, bool):
        raise DeskPilotError("CRAWL_ARGUMENT_INVALID")
    limits = CrawlLimits(
        max_pages=_int_arg(arguments, "max_pages", 10, minimum=1, maximum=50),
        max_depth=_int_arg(arguments, "max_depth", 2, minimum=0, maximum=5),
        max_bytes_per_page=_int_arg(arguments, "max_bytes_per_page", 524_288, minimum=1024, maximum=2_097_152),
        timeout_seconds=_float_arg(arguments, "timeout_seconds", 10.0, minimum=1.0, maximum=30.0),
        per_host_delay_seconds=_float_arg(arguments, "per_host_delay_seconds", 0.0, minimum=0.0, maximum=10.0),
        domain_allowlist=tuple(item.strip() for item in allowlist_raw if item.strip()),
        respect_robots=respect_robots,
    )
    result = crawl(url.strip(), limits=limits, transport=transport, resolver=resolver)
    return {"ok": True, "tool": TOOL_NAME, "result": result}
