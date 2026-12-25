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
import math
import re
import secrets
import time
from collections import deque
from pathlib import Path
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
    if not math.isfinite(ts):
        raise ValueError("timestamp must be finite")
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
    return json.dumps(
        record, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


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
        from relay import reject_json_constant
        with self._lock:
            return [json.loads(line, parse_constant=reject_json_constant) for line in self._buf]

    def lines(self) -> list[str]:
        with self._lock:
            return list(self._buf)

    def clear(self) -> None:
        with self._lock:
            self._buf.clear()


class RotatingJsonlFileSink:
    """Bounded, symlink-safe rotating JSONL file sink (zero external deps).

    Uses POSIX `O_NOFOLLOW | O_CLOEXEC` anchored via `open_safe_dir()` when
    available, enforces `0600` permissions via `os.fchmod()`, and rotates
    `path` -> `path.1` -> ... -> `path.<backup_count>` before exceeding
    `max_bytes`.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        max_bytes: int = 262_144,
        backup_count: int = 3,
        extra_secrets: tuple[str, ...] = (),
        clock: Callable[[], float] | None = None,
    ):
        if type(max_bytes) is not int or max_bytes < 256:
            raise ValueError("max_bytes must be an int >= 256")
        if type(backup_count) is not int or not 1 <= backup_count <= 20:
            raise ValueError("backup_count must be an int between 1 and 20")
        self._path = Path(path)
        self._max_bytes = max_bytes
        self._backup_count = backup_count
        self._extra_secrets = tuple(s for s in extra_secrets if s)
        self._clock = clock
        self._lock = RLock()

    def _rotate_locked(self) -> None:
        oldest = self._path.with_name(f"{self._path.name}.{self._backup_count}")
        if oldest.exists() or oldest.is_symlink():
            oldest.unlink()
        for idx in range(self._backup_count - 1, 0, -1):
            src = self._path.with_name(f"{self._path.name}.{idx}")
            dst = self._path.with_name(f"{self._path.name}.{idx + 1}")
            if src.exists() and not src.is_symlink():
                src.replace(dst)
        if self._path.exists() and not self._path.is_symlink():
            first = self._path.with_name(f"{self._path.name}.1")
            self._path.replace(first)

    def emit(
        self,
        event: str,
        *,
        correlation_id: str | None = None,
        level: str = "INFO",
        component: str = "relay",
        fields: dict[str, Any] | None = None,
    ) -> str:
        import os
        import stat
        from posix_open_safe import advisory_file_lock, open_safe_dir, supports_posix_nofollow

        line = format_event_jsonl(
            event,
            correlation_id=correlation_id,
            level=level,
            component=component,
            fields=fields,
            extra_secrets=self._extra_secrets,
            clock=self._clock,
        )
        encoded = (line + "\n").encode("ascii")

        lock_path = self._path.with_name(f"{self._path.name}.lock")
        with self._lock, advisory_file_lock(lock_path):
            self._path.parent.mkdir(parents=True, exist_ok=True)
            if self._path.is_symlink():
                raise ValueError("refusing symlink log target")
            if self._path.exists():
                st = os.lstat(self._path)
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError("refusing non-regular log target")
                if st.st_size + len(encoded) > self._max_bytes and st.st_size > 0:
                    self._rotate_locked()

            if supports_posix_nofollow():
                flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC
                with open_safe_dir(self._path.parent) as dir_fd:
                    fd = os.open(self._path.name, flags, 0o600, dir_fd=dir_fd)
                    try:
                        if not stat.S_ISREG(os.fstat(fd).st_mode):
                            raise ValueError("refusing non-regular log target")
                        os.fchmod(fd, 0o600)
                        view = memoryview(encoded)
                        while view:
                            written = os.write(fd, view)
                            if written <= 0:
                                raise OSError("short write to JSONL sink")
                            view = view[written:]
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                    os.fsync(dir_fd)
            else:
                with self._path.open("ab") as fh:
                    fh.write(encoded)
                    fh.flush()
        return line
