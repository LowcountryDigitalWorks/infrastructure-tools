"""Strict redirect-URI allowlist validation for identity callbacks."""
from __future__ import annotations

from urllib.parse import urlsplit

from deskpilot.errors import DeskPilotError

FORBIDDEN_SCHEMES = frozenset({"javascript", "data", "file", "vbscript", "about"})
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def normalize_redirect_uri(uri: object) -> str:
    if not isinstance(uri, str) or not uri or len(uri) > 2048:
        raise DeskPilotError("INVALID_REDIRECT_URI")
    parsed = urlsplit(uri)
    if parsed.fragment or parsed.username or parsed.password:
        raise DeskPilotError("INVALID_REDIRECT_URI")
    scheme = parsed.scheme.lower()
    if not scheme or scheme in FORBIDDEN_SCHEMES:
        raise DeskPilotError("INVALID_REDIRECT_URI")
    if scheme == "https":
        if not parsed.hostname:
            raise DeskPilotError("INVALID_REDIRECT_URI")
        return uri
    if scheme == "http":
        host = (parsed.hostname or "").lower()
        if host not in LOOPBACK_HOSTS:
            raise DeskPilotError("INVALID_REDIRECT_URI")
        return uri
    raise DeskPilotError("INVALID_REDIRECT_URI")


def validate_redirect_uri(uri: object, allowlist: frozenset[str] | set[str] | tuple[str, ...]) -> str:
    normalized = normalize_redirect_uri(uri)
    allowed = {normalize_redirect_uri(item) for item in allowlist}
    if normalized not in allowed:
        raise DeskPilotError("REDIRECT_URI_NOT_ALLOWED")
    return normalized
