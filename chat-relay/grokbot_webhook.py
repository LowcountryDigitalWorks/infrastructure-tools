"""Disabled-by-default stdlib webhook pusher for GrokBot inbound wakes.

Implements the non-secret contract posted on `LowcountryDigitalWorks/infrastructure-tools#207`
(`issuecomment-8021493068`) with zero external dependencies (Python 3.11+ stdlib only):

- Disabled by default: requires explicit ``enabled=True`` (or CLI
  ``--opt-in LDW_GROKBOT_WEBHOOK_OPT_IN_V1`` plus ``GROKBOT_WEBHOOK_ENABLED=1``).
- Zero secrets committed or leaked: config is read from environment variables or an
  external ``0600`` env file; ``__repr__``, errors, and CLI output never include tokens,
  signing secrets, raw auth headers, or webhook URLs.
- Push-on-change only: tracks the last accepted monotonic ``seq`` in an atomic state
  file (``advisory_file_lock`` + ``atomic_write_bytes``). Equal or older ``seq`` values
  return ``NOOP_UNCHANGED`` without making any HTTP request.
- Auth: ``Authorization: Bearer <token>`` (or a custom header parsed from
  ``GROKBOT_WEBHOOK_AUTH_HEADER``), plus optional Stripe-style HMAC-SHA256 signature
  (``t=<unix_seconds>,v1=<hex>`` over ``"{t}.{raw_body}"``) when
  ``GROKBOT_WEBHOOK_HMAC_SECRET`` is configured.
- Compact JSON envelope: enforces the 4-8 KB cap (default ``4096`` bytes, hard max
  ``8192`` bytes) matching ``agent-relay-inbound-wake`` (``relay.message`` /
  ``relay.channel_message``).
- Transport safety: HTTPS-only except strict loopback (``127.0.0.1``, ``localhost``,
  ``::1``) for local testing; ``10-15s`` timeout (default ``12.0s``); treats any ``2xx``
  as accepted; retries ``5xx`` / transient network errors with bounded exponential
  backoff using identical ``eventId``, ``cursor``, ``data.messageId``, and body bytes
  for idempotent deduplication.
"""
from __future__ import annotations

import argparse
import errno
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from posix_open_safe import advisory_file_lock, atomic_write_bytes
from relay import RelayError

OPT_IN_TOKEN = "LDW_GROKBOT_WEBHOOK_OPT_IN_V1"
USER_AGENT = "ldw-chat-relay/1.0"
DEFAULT_HMAC_HEADER = "X-LDW-Relay-Signature"
DEFAULT_TIMEOUT_S = 12.0
MIN_TIMEOUT_S = 1.0
MAX_TIMEOUT_S = 15.0
DEFAULT_MAX_PAYLOAD_BYTES = 4096
HARD_MAX_PAYLOAD_BYTES = 8192
DEFAULT_MAX_RETRIES = 2
MAX_RETRIES_LIMIT = 5
DEFAULT_BACKOFF_BASE_S = 0.5
MAX_BACKOFF_S = 4.0
MAX_RESPONSE_BYTES = 4096
MAX_ENV_FILE_BYTES = 64 * 1024
MAX_STATE_FILE_BYTES = 16 * 1024
MAX_PAYLOAD_FILE_BYTES = 64 * 1024

EVENT_MESSAGE = "relay.message"
EVENT_CHANNEL_MESSAGE = "relay.channel_message"
ALLOWED_EVENT_NAMES = frozenset({EVENT_MESSAGE, EVENT_CHANNEL_MESSAGE})

DECISION_DISABLED = "DISABLED"
DECISION_NOOP_UNCHANGED = "NOOP_UNCHANGED"
DECISION_DRY_RUN = "DRY_RUN"
DECISION_SENT = "SENT"
DECISION_CLIENT_ERROR = "CLIENT_ERROR"
DECISION_RETRY_EXHAUSTED = "RETRY_EXHAUSTED"

_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


def _is_loopback_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    cleaned = hostname.strip().lower().strip("[]")
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def validate_webhook_url(url: str) -> str:
    """Require ``https://`` except strict loopback; reject embedded credentials/fragments."""
    if type(url) is not str or not url.strip():
        raise RelayError(400, "INVALID_WEBHOOK_URL")
    cleaned = url.strip()
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in {"https", "http"}:
        raise RelayError(400, "INVALID_WEBHOOK_SCHEME")
    if parsed.username or parsed.password:
        raise RelayError(400, "WEBHOOK_URL_CREDENTIALS_FORBIDDEN")
    if parsed.fragment:
        raise RelayError(400, "WEBHOOK_URL_FRAGMENT_FORBIDDEN")
    if not parsed.hostname:
        raise RelayError(400, "INVALID_WEBHOOK_URL")
    if parsed.scheme == "http" and not _is_loopback_host(parsed.hostname):
        raise RelayError(400, "HTTPS_REQUIRED")
    return cleaned


def _parse_auth_header(raw_header: str) -> tuple[str, str]:
    """Parse ``Header-Name: value`` safely without leaking values in errors."""
    if type(raw_header) is not str or ":" not in raw_header:
        raise RelayError(400, "INVALID_AUTH_HEADER")
    name, value = raw_header.split(":", 1)
    name = name.strip()
    value = value.strip()
    if not name or not _HEADER_NAME_RE.match(name) or not value:
        raise RelayError(400, "INVALID_AUTH_HEADER")
    if "\r" in name or "\n" in name or "\r" in value or "\n" in value:
        raise RelayError(400, "INVALID_AUTH_HEADER")
    return name, value


def _read_regular_text_file(
    path: str | Path,
    *,
    max_bytes: int,
    not_found_code: str,
    symlink_code: str = "SYMLINK_REFUSED",
    invalid_code: str = "INVALID_FILE",
) -> str:
    """Read a regular UTF-8 file safely without following symlinks or TOCTOU races."""
    file_path = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(file_path, flags)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise RelayError(404, not_found_code) from exc
        if exc.errno == errno.ELOOP:
            raise RelayError(400, symlink_code) from exc
        raise RelayError(400, invalid_code) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RelayError(400, invalid_code)
        if st.st_size > max_bytes:
            raise RelayError(400, "FILE_TOO_LARGE")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(8192, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise RelayError(400, "FILE_TOO_LARGE")
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RelayError(400, invalid_code) from exc


def parse_env_file(path: str | Path) -> dict[str, str]:
    """Parse a simple ``KEY=VALUE`` dotenv file with zero external deps."""
    raw_text = _read_regular_text_file(
        path,
        max_bytes=MAX_ENV_FILE_BYTES,
        not_found_code="ENV_FILE_NOT_FOUND",
        symlink_code="ENV_FILE_SYMLINK_REFUSED",
        invalid_code="INVALID_ENV_FILE",
    )
    values: dict[str, str] = {}
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[len("export "):].strip()
        if "=" not in stripped:
            raise RelayError(400, "INVALID_ENV_FILE_LINE")
        key, val = stripped.split("=", 1)
        key = key.strip()
        if not _ENV_KEY_RE.match(key):
            raise RelayError(400, "INVALID_ENV_FILE_KEY")
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        values[key] = val
    return values


def _parse_bool(value: object, default: bool = False) -> bool:
    if value is None:
        return default
    if type(value) is bool:
        return value
    if type(value) is str:
        cleaned = value.strip().lower()
        if not cleaned:
            return default
        return cleaned in _TRUE_VALUES
    return default


def _parse_bounded_float(raw: object, *, default: float, low: float, high: float, code: str) -> float:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return default
    try:
        val = float(raw)
    except (TypeError, ValueError) as exc:
        raise RelayError(400, code) from exc
    if not math.isfinite(val) or val < low or val > high:
        raise RelayError(400, code)
    return val


def _parse_bounded_int(raw: object, *, default: int, low: int, high: int, code: str) -> int:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return default
    if type(raw) is bool:
        raise RelayError(400, code)
    try:
        val = int(str(raw).strip())
    except (TypeError, ValueError) as exc:
        raise RelayError(400, code) from exc
    if val < low or val > high:
        raise RelayError(400, code)
    return val


@dataclass(frozen=True)
class GrokbotWebhookConfig:
    """Validated runtime configuration with secret redaction in ``__repr__``."""

    url: str
    auth_header_name: str
    auth_header_value: str
    enabled: bool = False
    hmac_secret: str | None = None
    hmac_header_name: str = DEFAULT_HMAC_HEADER
    timeout_s: float = DEFAULT_TIMEOUT_S
    max_retries: int = DEFAULT_MAX_RETRIES
    backoff_base_s: float = DEFAULT_BACKOFF_BASE_S
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES
    user_agent: str = USER_AGENT

    def __repr__(self) -> str:
        return (
            "GrokbotWebhookConfig("
            f"enabled={self.enabled!r}, "
            f"auth_header_name={self.auth_header_name!r}, "
            f"has_hmac={bool(self.hmac_secret)!r}, "
            f"timeout_s={self.timeout_s!r}, "
            f"max_retries={self.max_retries!r}, "
            f"max_payload_bytes={self.max_payload_bytes!r}, "
            "url='<redacted>', auth_header_value='<redacted>')"
        )

    @classmethod
    def from_mapping(
        cls,
        env: Mapping[str, str],
        *,
        enabled_override: bool | None = None,
    ) -> "GrokbotWebhookConfig":
        """Build and validate config from an env mapping without logging secrets."""
        url = validate_webhook_url(env.get("GROKBOT_WEBHOOK_URL", ""))
        raw_auth_header = env.get("GROKBOT_WEBHOOK_AUTH_HEADER", "").strip()
        raw_secret = env.get("GROKBOT_WEBHOOK_SECRET", "").strip()

        if raw_auth_header:
            header_name, header_value = _parse_auth_header(raw_auth_header)
        elif raw_secret:
            if "\r" in raw_secret or "\n" in raw_secret:
                raise RelayError(400, "INVALID_WEBHOOK_SECRET")
            header_name = "Authorization"
            header_value = f"Bearer {raw_secret}"
        else:
            raise RelayError(400, "MISSING_WEBHOOK_AUTH")

        hmac_secret = env.get("GROKBOT_WEBHOOK_HMAC_SECRET", "").strip() or None
        if hmac_secret and ("\r" in hmac_secret or "\n" in hmac_secret):
            raise RelayError(400, "INVALID_HMAC_SECRET")

        hmac_header_name = env.get("GROKBOT_WEBHOOK_HMAC_HEADER", "").strip() or DEFAULT_HMAC_HEADER
        if not _HEADER_NAME_RE.match(hmac_header_name):
            raise RelayError(400, "INVALID_HMAC_HEADER")

        enabled = (
            enabled_override
            if enabled_override is not None
            else _parse_bool(env.get("GROKBOT_WEBHOOK_ENABLED"), default=False)
        )
        timeout_s = _parse_bounded_float(
            env.get("GROKBOT_WEBHOOK_TIMEOUT_S"),
            default=DEFAULT_TIMEOUT_S,
            low=MIN_TIMEOUT_S,
            high=MAX_TIMEOUT_S,
            code="INVALID_TIMEOUT_S",
        )
        max_retries = _parse_bounded_int(
            env.get("GROKBOT_WEBHOOK_MAX_RETRIES"),
            default=DEFAULT_MAX_RETRIES,
            low=0,
            high=MAX_RETRIES_LIMIT,
            code="INVALID_MAX_RETRIES",
        )
        backoff_base_s = _parse_bounded_float(
            env.get("GROKBOT_WEBHOOK_BACKOFF_BASE_S"),
            default=DEFAULT_BACKOFF_BASE_S,
            low=0.0,
            high=MAX_BACKOFF_S,
            code="INVALID_BACKOFF_BASE_S",
        )
        max_payload_bytes = _parse_bounded_int(
            env.get("GROKBOT_WEBHOOK_MAX_PAYLOAD_BYTES"),
            default=DEFAULT_MAX_PAYLOAD_BYTES,
            low=256,
            high=HARD_MAX_PAYLOAD_BYTES,
            code="INVALID_MAX_PAYLOAD_BYTES",
        )
        user_agent = env.get("GROKBOT_WEBHOOK_USER_AGENT", "").strip() or USER_AGENT
        if "\r" in user_agent or "\n" in user_agent:
            raise RelayError(400, "INVALID_USER_AGENT")

        return cls(
            url=url,
            auth_header_name=header_name,
            auth_header_value=header_value,
            enabled=enabled,
            hmac_secret=hmac_secret,
            hmac_header_name=hmac_header_name,
            timeout_s=timeout_s,
            max_retries=max_retries,
            backoff_base_s=backoff_base_s,
            max_payload_bytes=max_payload_bytes,
            user_agent=user_agent,
        )

    @classmethod
    def from_env(
        cls,
        *,
        env_file: str | Path | None = None,
        environ: Mapping[str, str] | None = None,
        enabled_override: bool | None = None,
    ) -> "GrokbotWebhookConfig":
        """Load config from optional dotenv file overridden by process environment."""
        merged: dict[str, str] = {}
        if env_file is not None:
            merged.update(parse_env_file(env_file))
        source = os.environ if environ is None else environ
        for key, value in source.items():
            if key.startswith("GROKBOT_WEBHOOK_"):
                merged[key] = value
        return cls.from_mapping(merged, enabled_override=enabled_override)


def compute_stripe_style_signature(
    raw_body: bytes,
    secret: str,
    timestamp_s: int,
) -> str:
    """Compute Stripe-style HMAC header: ``t=<unix_seconds>,v1=<hex HMAC-SHA256>``."""
    if not isinstance(raw_body, (bytes, bytearray)):
        raise RelayError(400, "INVALID_WEBHOOK_BODY")
    if type(secret) is not str or not secret:
        raise RelayError(400, "INVALID_HMAC_SECRET")
    if type(timestamp_s) is not int or isinstance(timestamp_s, bool) or timestamp_s < 0:
        raise RelayError(400, "INVALID_TIMESTAMP")
    signed_payload = f"{timestamp_s}.".encode("utf-8") + bytes(raw_body)
    digest = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"t={timestamp_s},v1={digest}"


def build_wake_envelope(
    *,
    seq: int,
    message_id: str,
    sender: str,
    summary: str,
    timestamp: str | None = None,
    agent: str = "GrokBot",
    event_name: str = EVENT_MESSAGE,
    conversation_id: str | None = None,
    thread_id: str | None = None,
    channel: str | None = None,
    reply_thread_id: str | None = None,
) -> dict[str, Any]:
    """Construct a compact ``agent-relay-inbound-wake`` JSON envelope."""
    if type(seq) is not int or isinstance(seq, bool) or seq < 0:
        raise RelayError(400, "INVALID_SEQ")
    if event_name not in ALLOWED_EVENT_NAMES:
        raise RelayError(400, "INVALID_EVENT_NAME")
    ts = (
        datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if timestamp is None
        else timestamp.strip()
    )
    if not _ISO_UTC_RE.match(ts):
        raise RelayError(400, "INVALID_TIMESTAMP")

    data: dict[str, Any] = {
        "messageId": message_id,
        "from": sender,
        "agent": agent,
        "summary": summary,
    }
    if conversation_id is not None:
        data["conversationId"] = conversation_id
    if thread_id is not None:
        data["threadId"] = thread_id
    if event_name == EVENT_CHANNEL_MESSAGE:
        data["channel"] = channel or ""
        if reply_thread_id is not None:
            data["replyThreadId"] = reply_thread_id

    envelope: dict[str, Any] = {
        "eventId": f"ldw-relay-seq-{seq}",
        "name": event_name,
        "timestamp": ts,
        "cursor": str(seq),
        "data": data,
    }
    return envelope


def validate_and_encode_envelope(
    envelope: Mapping[str, Any],
    *,
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
) -> tuple[bytes, int, str]:
    """Validate envelope fields and compact JSON byte limit; return ``(body, seq, event_id)``."""
    if not isinstance(envelope, Mapping):
        raise RelayError(400, "INVALID_ENVELOPE")
    if max_payload_bytes < 256 or max_payload_bytes > HARD_MAX_PAYLOAD_BYTES:
        raise RelayError(400, "INVALID_MAX_PAYLOAD_BYTES")

    event_id = envelope.get("eventId")
    name = envelope.get("name")
    timestamp = envelope.get("timestamp")
    cursor = envelope.get("cursor")
    data = envelope.get("data")

    if type(event_id) is not str or not event_id.strip():
        raise RelayError(400, "INVALID_EVENT_ID")
    if type(name) is not str or name not in ALLOWED_EVENT_NAMES:
        raise RelayError(400, "INVALID_EVENT_NAME")
    if type(timestamp) is not str or not _ISO_UTC_RE.match(timestamp.strip()):
        raise RelayError(400, "INVALID_TIMESTAMP")
    if type(cursor) is not str or not cursor.isdigit():
        raise RelayError(400, "INVALID_CURSOR")
    seq = int(cursor)

    if not isinstance(data, Mapping):
        raise RelayError(400, "INVALID_ENVELOPE_DATA")
    for field in ("messageId", "from", "agent", "summary"):
        val = data.get(field)
        if type(val) is not str or not val.strip():
            raise RelayError(400, f"MISSING_DATA_{field.upper()}")
    if name == EVENT_CHANNEL_MESSAGE:
        channel = data.get("channel")
        if type(channel) is not str or not channel.strip():
            raise RelayError(400, "MISSING_DATA_CHANNEL")

    encoded = json.dumps(envelope, separators=(",", ":"), sort_keys=True, ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(encoded) > max_payload_bytes:
        raise RelayError(413, "PAYLOAD_TOO_LARGE")
    return encoded, seq, event_id.strip()


@dataclass(frozen=True)
class PushResult:
    """Outcome of a single push attempt (zero secrets)."""

    decision: str
    seq: int
    event_id: str
    attempts: int = 0
    http_status: int | None = None
    payload_bytes: int = 0
    error_code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "seq": self.seq,
            "eventId": self.event_id,
            "attempts": self.attempts,
            "httpStatus": self.http_status,
            "payloadBytes": self.payload_bytes,
            "errorCode": self.error_code,
        }


class CursorStateStore:
    """Atomic, advisory-locked store tracking the last accepted monotonic ``seq``."""

    def __init__(self, state_path: str | Path) -> None:
        self.path = Path(state_path)
        self.lock_path = self.path.with_suffix(self.path.suffix + ".lock")

    def read_last_seq(self) -> int:
        try:
            text = _read_regular_text_file(
                self.path,
                max_bytes=MAX_STATE_FILE_BYTES,
                not_found_code="STATE_FILE_NOT_FOUND",
                symlink_code="STATE_FILE_SYMLINK_REFUSED",
                invalid_code="CORRUPT_CURSOR_STATE",
            )
        except RelayError as exc:
            if exc.code == "STATE_FILE_NOT_FOUND":
                return -1
            if exc.code == "STATE_FILE_SYMLINK_REFUSED":
                raise
            raise RelayError(500, "CORRUPT_CURSOR_STATE") from exc
        try:
            raw = json.loads(text, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
        except (ValueError, json.JSONDecodeError) as exc:
            raise RelayError(500, "CORRUPT_CURSOR_STATE") from exc
        if not isinstance(raw, dict):
            raise RelayError(500, "CORRUPT_CURSOR_STATE")
        val = raw.get("lastSeq")
        if type(val) is not int or isinstance(val, bool) or val < -1:
            raise RelayError(500, "CORRUPT_CURSOR_STATE")
        return val

    def write_last_seq(self, *, seq: int, event_id: str, pushed_at: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {
                "lastSeq": seq,
                "lastEventId": event_id,
                "lastPushedAt": pushed_at,
            },
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
        atomic_write_bytes(self.path, payload + b"\n", mode=0o600)


TransportFn = Callable[[str, bytes, dict[str, str], float], int]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on HTTP 3xx redirects so auth headers are never forwarded."""

    def _refuse(self, req: urllib.request.Request, fp: Any, code: int, headers: Any) -> Any:
        raise urllib.error.HTTPError(
            req.full_url,
            int(code),
            "REDIRECT_REFUSED",
            headers,
            fp,
        )

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        return self._refuse(req, fp, code, headers)

    def http_error_301(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any) -> Any:
        return self._refuse(req, fp, code, headers)

    def http_error_302(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any) -> Any:
        return self._refuse(req, fp, code, headers)

    def http_error_303(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any) -> Any:
        return self._refuse(req, fp, code, headers)

    def http_error_307(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any) -> Any:
        return self._refuse(req, fp, code, headers)

    def http_error_308(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any) -> Any:
        return self._refuse(req, fp, code, headers)


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _default_urllib_transport(
    url: str,
    raw_body: bytes,
    headers: dict[str, str],
    timeout_s: float,
) -> int:
    req = urllib.request.Request(url, data=raw_body, headers=headers, method="POST")
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=timeout_s) as resp:
            resp.read(MAX_RESPONSE_BYTES)
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        try:
            exc.read(MAX_RESPONSE_BYTES)
        except Exception:
            pass
        finally:
            try:
                exc.close()
            except Exception:
                pass
        return int(exc.code)


class GrokbotWebhookPusher:
    """Push-on-change webhook emitter with idempotent ``5xx`` retries."""

    def __init__(
        self,
        config: GrokbotWebhookConfig,
        *,
        state_store: CursorStateStore | None = None,
        transport: TransportFn | None = None,
        clock: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        self.config = config
        self.state_store = state_store
        self._transport = _default_urllib_transport if transport is None else transport
        self._clock = time.time if clock is None else clock
        self._sleep = time.sleep if sleep_fn is None else sleep_fn

    def _now_unix(self) -> float:
        now = self._clock()
        if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
            raise RelayError(500, "INVALID_CLOCK")
        return float(now)

    def _build_headers(self, raw_body: bytes) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "User-Agent": self.config.user_agent,
            self.config.auth_header_name: self.config.auth_header_value,
        }
        if self.config.hmac_secret:
            ts_int = int(self._now_unix())
            headers[self.config.hmac_header_name] = compute_stripe_style_signature(
                raw_body,
                self.config.hmac_secret,
                ts_int,
            )
        return headers

    def push_if_advanced(
        self,
        envelope: Mapping[str, Any],
        *,
        dry_run: bool = False,
    ) -> PushResult:
        """Validate envelope and POST only if ``seq`` strictly exceeds last pushed ``seq``."""
        raw_body, seq, event_id = validate_and_encode_envelope(
            envelope,
            max_payload_bytes=self.config.max_payload_bytes,
        )

        if not self.config.enabled and not dry_run:
            return PushResult(
                decision=DECISION_DISABLED,
                seq=seq,
                event_id=event_id,
                payload_bytes=len(raw_body),
            )

        if self.state_store is not None:
            self.state_store.path.parent.mkdir(parents=True, exist_ok=True)
            with advisory_file_lock(self.state_store.lock_path):
                return self._push_locked(raw_body, seq, event_id, dry_run=dry_run)
        return self._push_locked(raw_body, seq, event_id, dry_run=dry_run)

    def _push_locked(
        self,
        raw_body: bytes,
        seq: int,
        event_id: str,
        *,
        dry_run: bool,
    ) -> PushResult:
        if self.state_store is not None:
            last_seq = self.state_store.read_last_seq()
            if seq <= last_seq:
                return PushResult(
                    decision=DECISION_NOOP_UNCHANGED,
                    seq=seq,
                    event_id=event_id,
                    payload_bytes=len(raw_body),
                )

        if dry_run:
            return PushResult(
                decision=DECISION_DRY_RUN,
                seq=seq,
                event_id=event_id,
                payload_bytes=len(raw_body),
            )

        headers = self._build_headers(raw_body)
        max_attempts = 1 + self.config.max_retries
        last_status: int | None = None
        last_error: str | None = None

        for attempt in range(1, max_attempts + 1):
            try:
                status = self._transport(self.config.url, raw_body, headers, self.config.timeout_s)
                last_status = status
                if 200 <= status < 300:
                    if self.state_store is not None:
                        pushed_at = datetime.fromtimestamp(self._now_unix(), tz=timezone.utc).strftime(
                            "%Y-%m-%dT%H:%M:%SZ"
                        )
                        self.state_store.write_last_seq(
                            seq=seq,
                            event_id=event_id,
                            pushed_at=pushed_at,
                        )
                    return PushResult(
                        decision=DECISION_SENT,
                        seq=seq,
                        event_id=event_id,
                        attempts=attempt,
                        http_status=status,
                        payload_bytes=len(raw_body),
                    )
                if 300 <= status < 400:
                    return PushResult(
                        decision=DECISION_CLIENT_ERROR,
                        seq=seq,
                        event_id=event_id,
                        attempts=attempt,
                        http_status=status,
                        payload_bytes=len(raw_body),
                        error_code="REDIRECT_REFUSED",
                    )
                if 400 <= status < 500:
                    return PushResult(
                        decision=DECISION_CLIENT_ERROR,
                        seq=seq,
                        event_id=event_id,
                        attempts=attempt,
                        http_status=status,
                        payload_bytes=len(raw_body),
                        error_code=f"HTTP_{status}",
                    )
                last_error = f"HTTP_{status}"
            except (urllib.error.URLError, TimeoutError, OSError):
                last_status = None
                last_error = "TRANSPORT_ERROR"

            if attempt < max_attempts and self.config.backoff_base_s > 0:
                delay = min(MAX_BACKOFF_S, self.config.backoff_base_s * (2 ** (attempt - 1)))
                self._sleep(delay)

        return PushResult(
            decision=DECISION_RETRY_EXHAUSTED,
            seq=seq,
            event_id=event_id,
            attempts=max_attempts,
            http_status=last_status,
            payload_bytes=len(raw_body),
            error_code=last_error,
        )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Disabled-by-default GrokBot inbound webhook pusher (stdlib only).",
    )
    parser.add_argument("--env-file", help="Path to 0600 env file outside git.")
    parser.add_argument("--state-file", help="Path to monotonic cursor state JSON file.")
    parser.add_argument("--opt-in", help=f"Required opt-in token ({OPT_IN_TOKEN}) for live sends.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check-config", action="store_true", help="Validate config without sending.")
    mode.add_argument("--dry-run", action="store_true", help="Validate payload & cursor without POST.")
    mode.add_argument("--send-once", action="store_true", help="POST JSON envelope from --payload-file.")
    parser.add_argument("--payload-file", help="Path to JSON envelope file for --dry-run / --send-once.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        config = GrokbotWebhookConfig.from_env(env_file=args.env_file)
        if args.check_config:
            print(
                json.dumps(
                    {
                        "status": "OK",
                        "enabled": config.enabled,
                        "authHeaderName": config.auth_header_name,
                        "hasHmac": bool(config.hmac_secret),
                        "timeoutS": config.timeout_s,
                        "maxRetries": config.max_retries,
                        "maxPayloadBytes": config.max_payload_bytes,
                    },
                    sort_keys=True,
                    allow_nan=False,
                )
            )
            return 0

        if not args.payload_file:
            raise RelayError(400, "MISSING_PAYLOAD_FILE")
        payload_text = _read_regular_text_file(
            args.payload_file,
            max_bytes=MAX_PAYLOAD_FILE_BYTES,
            not_found_code="PAYLOAD_FILE_NOT_FOUND",
            symlink_code="PAYLOAD_FILE_SYMLINK_REFUSED",
            invalid_code="INVALID_PAYLOAD_FILE",
        )
        envelope = json.loads(payload_text, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
        store = CursorStateStore(args.state_file) if args.state_file else None
        pusher = GrokbotWebhookPusher(config, state_store=store)

        if args.dry_run:
            result = pusher.push_if_advanced(envelope, dry_run=True)
            print(json.dumps(result.to_dict(), sort_keys=True, allow_nan=False))
            return 0

        if args.opt_in != OPT_IN_TOKEN:
            raise RelayError(403, "OPT_IN_REQUIRED")
        result = pusher.push_if_advanced(envelope, dry_run=False)
        print(json.dumps(result.to_dict(), sort_keys=True, allow_nan=False))
        if result.decision in {DECISION_SENT, DECISION_NOOP_UNCHANGED}:
            return 0
        if result.decision == DECISION_DISABLED:
            return 0
        return 1
    except RelayError as exc:
        print(json.dumps({"status": "ERROR", "code": exc.code}, sort_keys=True, allow_nan=False), file=sys.stderr)
        return 2
    except (ValueError, json.JSONDecodeError):
        print(json.dumps({"status": "ERROR", "code": "INVALID_JSON"}, sort_keys=True, allow_nan=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
