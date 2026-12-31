"""Injectable HTTP transport used by identity and crawler modules."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Protocol
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: Mapping[str, str]
    body: bytes
    url: str


class HttpTransport(Protocol):
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 10.0,
        max_bytes: int = 1_048_576,
    ) -> HttpResponse:
        ...


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


_OPENER = build_opener(_NoRedirectHandler)


def _header_map(raw_headers) -> dict[str, str]:
    out: dict[str, str] = {}
    if raw_headers is None:
        return out
    for key, value in raw_headers.items():
        out[str(key).lower()] = str(value)
    return out


@dataclass
class StdlibHttpTransport:
    """urllib-based transport. Callers must apply SSRF checks before use."""

    user_agent: str = "DeskPilot/0.3"
    extra_headers: dict[str, str] = field(default_factory=dict)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 10.0,
        max_bytes: int = 1_048_576,
    ) -> HttpResponse:
        merged = {"User-Agent": self.user_agent, "Accept": "*/*"}
        merged.update(self.extra_headers)
        if headers:
            merged.update(headers)
        request = Request(url, data=body, headers=merged, method=method.upper())
        try:
            with _OPENER.open(request, timeout=timeout) as response:
                raw = response.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    raw = raw[:max_bytes]
                return HttpResponse(
                    status=int(getattr(response, "status", 200)),
                    headers=_header_map(response.headers),
                    body=raw,
                    url=str(getattr(response, "geturl", lambda: url)() or url),
                )
        except HTTPError as exc:
            raw = exc.read(max_bytes + 1) if exc.fp is not None else b""
            if len(raw) > max_bytes:
                raw = raw[:max_bytes]
            return HttpResponse(
                status=int(exc.code),
                headers=_header_map(exc.headers),
                body=raw,
                url=url,
            )
        except URLError as exc:
            raise ConnectionError(str(exc.reason) if getattr(exc, "reason", None) else "HTTP_TRANSPORT_FAILED") from exc
