"""Lightweight zero-dependency structured JSONL observability helper.

Provides stdlib-only observability primitives for LDW Chat Relay without any
external logging frameworks or network egress:
- CSPRNG correlation IDs (`new_correlation_id`) to trace operations across
  Stages 1–5 without exposing internal secrets or message bodies.
- Recursive secret-redaction filter (`redact_sensitive`) masking sensitive key
  names and known token/secret prefixes (`ghp_`, `github_pat_`, `xoxb-`,
  `xoxp-`, `whsec_`, `sk-`, `Bearer ...`).
- Single-line JSONL event formatter (`format_event_jsonl`) that escapes quotes
  and newlines via `json.dumps` to prevent log injection, preserving
  `wake_authority="NONE"`.
- Bounded in-memory ring buffer (`JsonlEventSink`) for unit tests and local
  diagnostics with zero unbounded disk/memory growth.
"""
from __future__ import annotations

import json
import re
import secrets
import time
from collections import deque
from threading import RLock
from typing import Any, Callable

OBSERVABILITY_SCHEMA = "ldw-relay-event-v1"
REDACTED_VALUE = "[REDACTED]"

ALLOWED_LEVELS = frozenset({"DEBUG", "INFO", "WARN", "ERROR"})

_SENSITIVE_KEY_PARTS = (
    "token",
    "secret",
    "password",
    "passwd",
    "authorization",
    "cookie",
    "api_key",
    "apikey",
    "bearer",
    "credential",
    "private_key",
    "mac_key",
)

_SECRET_VALUE_PATTERNS = (
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bwhsec_[A-Za-z0-9+/=_-]{8,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
)

_EVENT_NAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_MAX_DEPTH = 6


def new_correlation_id() -> str:
    """Return a 32-hex-character CSPRNG correlation ID."""
    return secrets.token_hex(16)


def _is_sensitive_key(key: str) -> bool:
    folded = key.casefold()
    return any(part in folded for part in _SENSITIVE_KEY_PARTS)


def _redact_string(value: str, extra_secrets: tuple[str, ...]) -> str:
    out = value
    for secret in extra_secrets:
        if secret and secret in out:
            out = out.replace(secret, REDACTED_VALUE)
    for pattern in _SECRET_VALUE_PATTERNS:
        out = pattern.sub(REDACTED_VALUE, out)
    return out


def redact_sensitive(
    value: Any,
    *,
    extra_secrets: tuple[str, ...] = (),
    _depth: int = 0,
) -> Any:
    """Recursively redact sensitive keys and known secret patterns."""
    if _depth >= _MAX_DEPTH:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _is_sensitive_key(key_str):
                redacted[key_str] = REDACTED_VALUE
            else:
                redacted[key_str] = redact_sensitive(
                    v, extra_secrets=extra_secrets, _depth=_depth + 1
                )
        return redacted
    if isinstance(value, list):
        return [
            redact_sensitive(item, extra_secrets=extra_secrets, _depth=_depth + 1)
            for item in value
        ]
    if isinstance(value, tuple):
        return [
            redact_sensitive(item, extra_secrets=extra_secrets, _depth=_depth + 1)
            for item in value
        ]
    if isinstance(value, str):
        return _redact_string(value, extra_secrets)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return _redact_string(str(value), extra_secrets)


def format_event_jsonl(
    event: str,
    *,
    correlation_id: str | None = None,
    level: str = "INFO",
    component: str = "relay",
    fields: dict[str, Any] | None = None,
    extra_secrets: tuple[str, ...] = (),
    clock: Callable[[], float] | None = None,
) -> str:
    """Format a single redacted, injection-safe JSONL observability line."""
    if type(event) is not str or not _EVENT_NAME_RE.match(event):
        raise ValueError("invalid event name")
    lvl = level.upper()
    if lvl not in ALLOWED_LEVELS:
        raise ValueError("invalid log level")
    if type(component) is not str or not _EVENT_NAME_RE.match(component):
        raise ValueError("invalid component name")
    ts = float(clock()) if clock is not None else time.time()
    cid = correlation_id if correlation_id is not None else new_correlation_id()
    safe_fields = (
        redact_sensitive(fields, extra_secrets=extra_secrets)
        if fields is not None
        else {}
    )
    record = {
        "schema": OBSERVABILITY_SCHEMA,
        "ts": ts,
        "level": lvl,
        "component": component,
        "event": event,
        "correlation_id": _redact_string(str(cid), extra_secrets),
        "wake_authority": "NONE",
        "fields": safe_fields,
    }
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


class JsonlEventSink:
    """Bounded in-memory ring buffer for redacted JSONL observability events."""

    def __init__(
        self,
        *,
        maxlen: int = 256,
        extra_secrets: tuple[str, ...] = (),
        clock: Callable[[], float] | None = None,
    ):
        if type(maxlen) is not int or maxlen < 1:
            raise ValueError("maxlen must be a positive int")
        self._buf: deque[str] = deque(maxlen=maxlen)
        self._extra_secrets = tuple(s for s in extra_secrets if s)
        self._clock = clock
        self._lock = RLock()

    def emit(
        self,
        event: str,
        *,
        correlation_id: str | None = None,
        level: str = "INFO",
        component: str = "relay",
        fields: dict[str, Any] | None = None,
    ) -> str:
        line = format_event_jsonl(
            event,
            correlation_id=correlation_id,
            level=level,
            component=component,
            fields=fields,
            extra_secrets=self._extra_secrets,
            clock=self._clock,
        )
        with self._lock:
            self._buf.append(line)
        return line

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [json.loads(line) for line in self._buf]

    def lines(self) -> list[str]:
        with self._lock:
            return list(self._buf)

    def clear(self) -> None:
        with self._lock:
            self._buf.clear()
