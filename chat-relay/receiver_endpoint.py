"""Executable stdlib-only HTTP receiver endpoint adapter for CrewStew.

Wires ``admission_authority.py`` + ``receiver_correlation.py`` together behind
``grokbot_webhook.py``-compatible HMAC-SHA256 verification, timestamp skew
guards, strict body size caps, strict RFC 8259 JSON, and fail-closed defaults.

Zero external dependencies (Python 3.11+ stdlib only):

- Disabled and loopback-only by default: refuses non-loopback bind addresses
  (only ``127.0.0.1``, ``localhost``, and ``::1``) and never auto-binds to
  public interfaces. Live CLI serving requires both
  ``CREWSTEW_RECEIVER_ENABLED=1`` and ``--opt-in LDW_CREWSTEW_RECEIVER_OPT_IN_V1``.
- Signature verification matches ``grokbot_webhook.py``:
  ``X-LDW-Relay-Signature: t=<unix_seconds>,v1=<hex HMAC-SHA256>`` signed over
  exact raw request bytes formatted as ``"{t}.{raw_body}"``, checked with
  constant-time ``hmac.compare_digest`` and bounded ``+/- tolerance_s`` clock
  skew (default ``300`` seconds).
- Strict RFC 8259 JSON: rejects duplicate keys, ``NaN``/``Infinity``, invalid
  UTF-8, non-object roots, and missing/invalid envelope fields.
- Bounded body size: enforces ``DEFAULT_MAX_PAYLOAD_BYTES = 4096`` (hard max
  ``HARD_MAX_PAYLOAD_BYTES = 8192``) matching ``grokbot_webhook.py``, requires
  a valid ``Content-Length`` header, and refuses ``Transfer-Encoding``.
- Never trusts unchecked external ``known_new`` / ``knownNew`` flags: rejects
  them fail-closed (``403 EXTERNAL_KNOWN_NEW_REFUSED``) and derives admission
  strictly via ``AdmissionAuthority`` (``ISSUED -> PREPARED -> CONSUMED``) bound
  to exact ``lineage_epoch`` and receiver ``ledger_id``.
- Advances ``ReceiverCorrelationStore`` strictly forward across
  ``RECEIVED -> ACK -> START -> TERMINAL -> REPLY`` with duplicate replay
  protection (``409 DUPLICATE_EVENT`` / tombstoned holds) without re-executing
  the dispatch handler.
- Exposes redacted ``GET /health`` and ``GET /status`` endpoints containing
  only non-secret readiness and aggregate counters (zero tokens, zero raw
  secrets, zero full plaintext digests or raw ``eventId`` strings).
"""
from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping
from dataclasses import dataclass
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import threading
import time
from typing import Any
from urllib.parse import urlsplit

from admission_authority import (
    ADMISSION_SCHEMA,
    AdmissionAuthority,
    AdmissionProof,
    _get_store_ledger_id,
)
from grokbot_webhook import (
    ALLOWED_EVENT_NAMES,
    DEFAULT_HMAC_HEADER,
    DEFAULT_MAX_PAYLOAD_BYTES,
    EVENT_CHANNEL_MESSAGE,
    HARD_MAX_PAYLOAD_BYTES,
    _HEADER_NAME_RE,
    _ISO_UTC_RE,
    _is_loopback_host,
    _parse_bool,
    _parse_bounded_int,
    parse_env_file,
)
from webhook_dedupe import hash_event_id
from receiver_correlation import (
    CORRELATION_SCHEMA,
    RECOVERY_HISTORY_EXHAUSTED_HOLD,
    RECOVERY_HORIZON_EXPIRED_HOLD,
    RECOVERY_TOMBSTONED_HOLD,
    STAGE_ACK,
    STAGE_REPLY,
    STAGE_START,
    STAGE_TERMINAL,
    TERMINAL_STATUSES,
    compute_reconciliation_mac,
    ReceiverCorrelationStore,
)
from relay_common import RelayError, non_empty_id

RECEIVER_OPT_IN_TOKEN = "LDW_CREWSTEW_RECEIVER_OPT_IN_V1"
DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_BIND_PORT = 0
DEFAULT_WEBHOOK_PATH = "/webhook"
DEFAULT_HEALTH_PATH = "/health"
DEFAULT_STATUS_PATH = "/status"
DEFAULT_ROOM_ID = "default-room"
DEFAULT_TOLERANCE_S = 300
MIN_PAYLOAD_BYTES = 256
MAX_TOLERANCE_S = 3600

_ASCII_NONNEG_INT_RE = re.compile(r"^[0-9]+$")
_SHA256_HEX_LOWER_RE = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_KNOWN_NEW_KEYS = frozenset({"known_new", "knownNew"})
_JSON_CONTENT_TYPE = "application/json; charset=utf-8"
_MAX_SECRET_FILE_BYTES = 4096
ALLOWED_DISPATCHER_MODES = frozenset({"none", "poll_only", "pinned"})

DispatchFn = Callable[[dict[str, Any]], str | None]
ProofProviderFn = Callable[[str, str, dict[str, Any]], AdmissionProof | None]


def _file_identity(st: os.stat_result | None) -> tuple[int, int] | None:
    if st is None:
        return None
    return (st.st_dev, st.st_ino)


def _validate_canonical_abs_path(path: str | Path, *, error_code: str) -> Path:
    """Reject relative paths, traversal segments, and noncanonical forms up front.

    Static canonical path checks are distinct from native race/scope guarantees
    and from Windows NTFS ACL qualification.
    """
    if not isinstance(path, (str, Path)):
        raise RelayError(400, error_code)
    raw = os.fspath(path)
    if not raw or not raw.strip() or "\x00" in raw or "\r" in raw or "\n" in raw:
        raise RelayError(400, error_code)
    if not os.path.isabs(raw):
        raise RelayError(400, error_code)
    sep_chars = [os.sep] + ([os.altsep] if os.altsep else [])
    parts = [raw]
    for sep in sep_chars:
        parts = [sub for part in parts for sub in part.split(sep)]
    if ".." in parts or "." in parts:
        raise RelayError(400, error_code)
    if os.path.normpath(raw) != raw:
        raise RelayError(400, error_code)
    canonical = Path(raw)
    if not canonical.name or canonical == canonical.parent:
        raise RelayError(400, error_code)
    return canonical


def _open_parent_dir_fd(
    canonical: Path,
    *,
    error_code: str,
    expected_uid: int | None = None,
) -> int:
    """Walk from root to ``canonical.parent`` using ``dir_fd`` + ``O_NOFOLLOW``.

    Validates every component via ``os.fstat`` on the opened descriptor:
    - Rejects symlinks and non-directories at every step.
    - Rejects group/world-writable ancestors without the sticky bit.
    - Requires the immediate parent directory to match ``expected_uid``
      (defaults to ``os.geteuid()``) and be owner-private (``mode & 0o077 == 0``).
    Caller must close the returned descriptor.
    """
    uid = expected_uid if expected_uid is not None else os.geteuid()
    parent = canonical.parent
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    components = parent.parts
    if not components or components[0] != os.sep:
        raise RelayError(400, error_code)
    try:
        curr_fd = os.open(os.sep, dir_flags)
    except OSError as exc:
        raise RelayError(400, error_code) from exc
    try:
        rel_parts = components[1:]
        if not rel_parts:
            st = os.fstat(curr_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise RelayError(400, error_code)
            if st.st_uid != uid or (stat.S_IMODE(st.st_mode) & 0o077):
                raise RelayError(400, error_code)
            return curr_fd

        st_root = os.fstat(curr_fd)
        if not stat.S_ISDIR(st_root.st_mode):
            raise RelayError(400, error_code)
        root_mode = stat.S_IMODE(st_root.st_mode)
        if (root_mode & 0o022) and not (root_mode & stat.S_ISVTX):
            raise RelayError(400, error_code)

        for idx, name in enumerate(rel_parts):
            if not name or name in (".", "..") or os.sep in name:
                raise RelayError(400, error_code)
            try:
                nxt_fd = os.open(name, dir_flags, dir_fd=curr_fd)
            except OSError as exc:
                raise RelayError(400, error_code) from exc
            os.close(curr_fd)
            curr_fd = nxt_fd
            st = os.fstat(curr_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise RelayError(400, error_code)
            mode = stat.S_IMODE(st.st_mode)
            is_immediate = idx == len(rel_parts) - 1
            if is_immediate:
                if st.st_uid != uid:
                    raise RelayError(400, error_code)
                if mode & 0o077:
                    raise RelayError(400, error_code)
            else:
                if (mode & 0o022) and not (mode & stat.S_ISVTX):
                    raise RelayError(400, error_code)
        return curr_fd
    except Exception:
        os.close(curr_fd)
        raise


def _check_safe_parent_chain(
    target: Path,
    *,
    error_code: str,
    expected_uid: int | None = None,
) -> Path:
    """Validate canonical absolute path and full ancestor chain fail-closed."""
    canonical = _validate_canonical_abs_path(target, error_code=error_code)
    if os.name == "posix":
        dir_fd = _open_parent_dir_fd(
            canonical,
            error_code=error_code,
            expected_uid=expected_uid,
        )
        os.close(dir_fd)
    return canonical


def _check_safe_existing_file(
    target: Path,
    *,
    error_code: str,
    expected_uid: int | None = None,
    require_exact_0600: bool = True,
) -> os.stat_result | None:
    """Fail closed on noncanonical paths, symlinks, non-regular files, wrong owner, or non-0600 mode."""
    canonical = _validate_canonical_abs_path(target, error_code=error_code)
    if os.name == "posix":
        dir_fd = _open_parent_dir_fd(
            canonical,
            error_code=error_code,
            expected_uid=expected_uid,
        )
        try:
            try:
                st = os.lstat(canonical.name, dir_fd=dir_fd)
            except FileNotFoundError:
                return None
        finally:
            os.close(dir_fd)
    else:
        try:
            st = os.lstat(canonical)
        except FileNotFoundError:
            return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RelayError(400, error_code)
    if os.name == "posix":
        uid = expected_uid if expected_uid is not None else os.geteuid()
        if st.st_uid != uid:
            raise RelayError(400, error_code)
        mode = stat.S_IMODE(st.st_mode)
        if require_exact_0600:
            if mode != 0o600:
                raise RelayError(400, error_code)
        elif mode & 0o077:
            raise RelayError(400, error_code)
    return st


def validate_store_path(
    path: str | Path,
    *,
    code: str,
    expected_uid: int | None = None,
) -> Path:
    """Validate an explicit canonical correlation or admission store path fail-closed."""
    canonical = _validate_canonical_abs_path(path, error_code=code)
    _check_safe_existing_file(
        canonical,
        error_code=code,
        expected_uid=expected_uid,
        require_exact_0600=True,
    )
    return canonical


def _read_secret_file_with_id(
    path: str | Path,
    *,
    error_code: str = "INVALID_SECRET_FILE",
    expected_uid: int | None = None,
) -> tuple[str, tuple[int, int]]:
    """Read a secret and derive ``(st_dev, st_ino)`` from the exact same opened ``fd``."""
    canonical = _validate_canonical_abs_path(path, error_code=error_code)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    if os.name == "posix":
        dir_fd = _open_parent_dir_fd(
            canonical,
            error_code=error_code,
            expected_uid=expected_uid,
        )
        try:
            try:
                fd = os.open(canonical.name, flags, dir_fd=dir_fd)
            except OSError as exc:
                raise RelayError(400, error_code) from exc
        finally:
            os.close(dir_fd)
    else:
        try:
            fd = os.open(str(canonical), flags)
        except OSError as exc:
            raise RelayError(400, error_code) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RelayError(400, error_code)
        if os.name == "posix":
            uid = expected_uid if expected_uid is not None else os.geteuid()
            if st.st_uid != uid:
                raise RelayError(400, error_code)
            if stat.S_IMODE(st.st_mode) != 0o600:
                raise RelayError(400, error_code)
        ident = (st.st_dev, st.st_ino)
        chunks: list[bytes] = []
        remaining = _MAX_SECRET_FILE_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    if len(raw) > _MAX_SECRET_FILE_BYTES:
        raise RelayError(400, error_code)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RelayError(400, error_code) from exc
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith(("\n", "\r")):
        text = text[:-1]
    if not text or "\r" in text or "\n" in text:
        raise RelayError(400, error_code)
    return text, ident


def read_secret_file(
    path: str | Path,
    *,
    error_code: str = "INVALID_SECRET_FILE",
    expected_uid: int | None = None,
) -> str:
    """Read a single secret from a canonical, regular, non-symlink, owner-matched exact POSIX 0600 file."""
    text, _ = _read_secret_file_with_id(
        path,
        error_code=error_code,
        expected_uid=expected_uid,
    )
    return text


def provision_secret_file(path: str | Path, *, nbytes: int = 32) -> Path:
    """Atomically create a new 0600 secret file using O_CREAT|O_EXCL via dir_fd (zero stdout)."""
    if type(nbytes) is not int or isinstance(nbytes, bool) or not (16 <= nbytes <= 128):
        raise RelayError(400, "INVALID_SECRET_LENGTH")
    canonical = _validate_canonical_abs_path(path, error_code="INVALID_SECRET_FILE")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    if os.name == "posix":
        dir_fd = _open_parent_dir_fd(canonical, error_code="INVALID_SECRET_FILE")
        try:
            try:
                fd = os.open(canonical.name, flags, 0o600, dir_fd=dir_fd)
            except FileExistsError as exc:
                raise RelayError(409, "SECRET_FILE_EXISTS") from exc
            except OSError as exc:
                raise RelayError(400, "INVALID_SECRET_FILE") from exc
        finally:
            os.close(dir_fd)
    else:
        if not canonical.parent.exists():
            raise RelayError(400, "INVALID_SECRET_FILE")
        try:
            fd = os.open(str(canonical), flags, 0o600)
        except FileExistsError as exc:
            raise RelayError(409, "SECRET_FILE_EXISTS") from exc
        except OSError as exc:
            raise RelayError(400, "INVALID_SECRET_FILE") from exc
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        payload = (secrets.token_urlsafe(nbytes) + "\n").encode("ascii")
        view = memoryview(payload)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    finally:
        os.close(fd)
    return canonical


def _load_distinct_secret_with_id(
    env: Mapping[str, str],
    *,
    file_key: str,
    value_keys: tuple[str, ...],
    missing_code: str,
    file_error_code: str = "INVALID_SECRET_FILE",
    required: bool = True,
) -> tuple[str | None, tuple[int, int] | None]:
    file_raw = env.get(file_key, "").strip()
    inline_raw = ""
    for vk in value_keys:
        cand = env.get(vk, "").strip()
        if cand:
            inline_raw = cand
            break
    if file_raw and inline_raw:
        raise RelayError(400, "AMBIGUOUS_SECRET_SOURCE")
    if file_raw:
        val, ident = _read_secret_file_with_id(file_raw, error_code=file_error_code)
        return val, ident
    if inline_raw:
        return inline_raw, None
    if required:
        raise RelayError(400, missing_code)
    return None, None


def _truncate_digest(digest: str | None) -> str | None:
    if not isinstance(digest, str) or len(digest) < 12:
        return None
    return f"{digest[:12]}..."


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise RelayError(400, "DUPLICATE_JSON_KEY")
        out[key] = value
    return out


def _reject_nonfinite_constant(_token: str) -> Any:
    raise RelayError(400, "NONFINITE_JSON_NUMBER")


def _get_header_ci(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, value in headers.items():
        if isinstance(key, str) and key.lower() == target and isinstance(value, str):
            return value.strip()
    return None


def _validate_path(path: str, code: str) -> str:
    if type(path) is not str or not path.startswith("/") or " " in path or "?" in path or "#" in path:
        raise RelayError(400, code)
    if "\r" in path or "\n" in path:
        raise RelayError(400, code)
    return path


def _parse_stripe_style_signature(header_value: str) -> tuple[int, list[str]]:
    """Parse ``t=<unix_seconds>,v1=<hex>`` header strictly."""
    if type(header_value) is not str or not header_value.strip():
        raise RelayError(401, "HMAC_SIGNATURE_MISSING")
    timestamps: list[int] = []
    v1_sigs: list[str] = []
    for raw_part in header_value.split(","):
        part = raw_part.strip()
        if not part:
            continue
        if "=" not in part:
            raise RelayError(401, "HMAC_SIGNATURE_MALFORMED")
        key, _, value = part.partition("=")
        key = key.strip()
        value = value.strip()
        if key == "t":
            if not _ASCII_NONNEG_INT_RE.match(value):
                raise RelayError(401, "HMAC_TIMESTAMP_INVALID")
            timestamps.append(int(value))
        elif key == "v1":
            lowered = value.lower()
            if not _SHA256_HEX_LOWER_RE.match(lowered):
                raise RelayError(401, "HMAC_SIGNATURE_MALFORMED")
            v1_sigs.append(lowered)
    if len(timestamps) != 1:
        raise RelayError(401, "HMAC_TIMESTAMP_INVALID")
    if not v1_sigs:
        raise RelayError(401, "HMAC_SIGNATURE_MISSING")
    return timestamps[0], v1_sigs


def verify_grokbot_signature(
    *,
    headers: Mapping[str, str],
    raw_body: bytes,
    secret: str,
    header_name: str = DEFAULT_HMAC_HEADER,
    now: float | None = None,
    tolerance_s: int = DEFAULT_TOLERANCE_S,
) -> int:
    """Verify ``grokbot_webhook.py`` Stripe-style HMAC-SHA256 signature.

    Returns the verified integer unix timestamp on success; raises ``RelayError``
    (HTTP ``401``) on missing, malformed, stale, or mismatched signatures without
    leaking secrets or raw signature values.
    """
    if not isinstance(raw_body, (bytes, bytearray)):
        raise RelayError(400, "INVALID_WEBHOOK_BODY")
    if type(secret) is not str or not secret:
        raise RelayError(500, "MISSING_HMAC_SECRET")
    if type(tolerance_s) is not int or tolerance_s < 0:
        raise RelayError(400, "INVALID_TOLERANCE_S")

    sig_header = _get_header_ci(headers, header_name)
    if not sig_header:
        raise RelayError(401, "HMAC_SIGNATURE_MISSING")

    ts_int, candidates = _parse_stripe_style_signature(sig_header)

    if now is None:
        current = time.time()
    else:
        if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
            raise RelayError(500, "INVALID_CLOCK")
        current = float(now)

    if abs(current - ts_int) > tolerance_s:
        raise RelayError(401, "HMAC_TIMESTAMP_SKEW")

    signed_payload = f"{ts_int}.".encode("utf-8") + bytes(raw_body)
    expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()

    matched = False
    for candidate in candidates:
        if hmac.compare_digest(candidate, expected):
            matched = True
    if not matched:
        raise RelayError(401, "HMAC_SIGNATURE_INVALID")
    return ts_int


def parse_and_validate_webhook_json(raw_body: bytes) -> tuple[dict[str, Any], str, int]:
    """Parse strict RFC 8259 JSON and validate ``grokbot_webhook.py`` envelope fields.

    Refuses injected external ``known_new`` / ``knownNew`` keys at top level or
    inside ``data`` with ``403 EXTERNAL_KNOWN_NEW_REFUSED``.
    """
    if not raw_body:
        raise RelayError(400, "EMPTY_BODY")
    try:
        text = raw_body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RelayError(400, "INVALID_UTF8") from exc

    try:
        envelope = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite_constant,
        )
    except RelayError:
        raise
    except (ValueError, json.JSONDecodeError) as exc:
        raise RelayError(400, "INVALID_JSON") from exc

    if not isinstance(envelope, dict):
        raise RelayError(400, "INVALID_ENVELOPE")

    if any(key in _FORBIDDEN_KNOWN_NEW_KEYS for key in envelope):
        raise RelayError(403, "EXTERNAL_KNOWN_NEW_REFUSED")

    data = envelope.get("data")
    if not isinstance(data, dict):
        raise RelayError(400, "INVALID_ENVELOPE_DATA")
    if any(key in _FORBIDDEN_KNOWN_NEW_KEYS for key in data):
        raise RelayError(403, "EXTERNAL_KNOWN_NEW_REFUSED")

    event_id = envelope.get("eventId")
    name = envelope.get("name")
    timestamp = envelope.get("timestamp")
    cursor = envelope.get("cursor")

    if type(event_id) is not str or not event_id.strip():
        raise RelayError(400, "INVALID_EVENT_ID")
    if type(name) is not str or name not in ALLOWED_EVENT_NAMES:
        raise RelayError(400, "INVALID_EVENT_NAME")
    if type(timestamp) is not str or not _ISO_UTC_RE.match(timestamp.strip()):
        raise RelayError(400, "INVALID_TIMESTAMP")
    if type(cursor) is not str or not cursor.isdigit():
        raise RelayError(400, "INVALID_CURSOR")
    seq = int(cursor)

    for field in ("messageId", "from", "agent", "summary"):
        val = data.get(field)
        if type(val) is not str or not val.strip():
            raise RelayError(400, f"MISSING_DATA_{field.upper()}")
    if name == EVENT_CHANNEL_MESSAGE:
        channel = data.get("channel")
        if type(channel) is not str or not channel.strip():
            raise RelayError(400, "MISSING_DATA_CHANNEL")

    return envelope, event_id.strip(), seq


@dataclass(frozen=True)
class ReceiverEndpointConfig:
    """Validated runtime configuration with secret redaction in ``__repr__``."""

    hmac_secret: str
    correlation_path: Path
    admission_path: Path
    admission_master_secret: bytes
    host: str = DEFAULT_BIND_HOST
    port: int = DEFAULT_BIND_PORT
    enabled: bool = False
    webhook_path: str = DEFAULT_WEBHOOK_PATH
    health_path: str = DEFAULT_HEALTH_PATH
    status_path: str = DEFAULT_STATUS_PATH
    hmac_header_name: str = DEFAULT_HMAC_HEADER
    tolerance_s: int = DEFAULT_TOLERANCE_S
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES
    room_id: str = DEFAULT_ROOM_ID
    lineage_epoch: str = "v1"
    auto_issue_admission: bool = True
    auto_advance_stages: bool = False
    reconciliation_secret: str | None = None
    dispatcher_mode: str = "none"
    dispatcher_allowlist: tuple[str, ...] = ()
    dispatcher_adapter_id: str | None = None

    def __post_init__(self) -> None:
        if type(self.hmac_secret) is not str or not self.hmac_secret:
            raise RelayError(400, "MISSING_HMAC_SECRET")
        if "\r" in self.hmac_secret or "\n" in self.hmac_secret:
            raise RelayError(400, "INVALID_HMAC_SECRET")
        if not isinstance(self.admission_master_secret, (bytes, bytearray)) or len(self.admission_master_secret) < 16:
            raise RelayError(400, "INVALID_ADMISSION_SECRET")
        if not _is_loopback_host(self.host):
            raise RelayError(400, "NON_LOOPBACK_BIND_REFUSED")
        if type(self.port) is not int or isinstance(self.port, bool) or not (0 <= self.port <= 65535):
            raise RelayError(400, "INVALID_BIND_PORT")
        if type(self.enabled) is not bool:
            raise RelayError(400, "INVALID_ENABLED_FLAG")
        _validate_path(self.webhook_path, "INVALID_WEBHOOK_PATH")
        _validate_path(self.health_path, "INVALID_HEALTH_PATH")
        _validate_path(self.status_path, "INVALID_STATUS_PATH")
        if not _HEADER_NAME_RE.match(self.hmac_header_name):
            raise RelayError(400, "INVALID_HMAC_HEADER")
        if type(self.tolerance_s) is not int or not (0 <= self.tolerance_s <= MAX_TOLERANCE_S):
            raise RelayError(400, "INVALID_TOLERANCE_S")
        if type(self.max_payload_bytes) is not int or not (
            MIN_PAYLOAD_BYTES <= self.max_payload_bytes <= HARD_MAX_PAYLOAD_BYTES
        ):
            raise RelayError(400, "INVALID_MAX_PAYLOAD_BYTES")
        non_empty_id(self.room_id, "ADMISSION_ROOM_INVALID")
        non_empty_id(self.lineage_epoch, "INVALID_LINEAGE_EPOCH")
        validate_store_path(self.correlation_path, code="INVALID_CORRELATION_PATH")
        validate_store_path(self.admission_path, code="INVALID_ADMISSION_PATH")
        if self.correlation_path.resolve(strict=False) == self.admission_path.resolve(strict=False):
            raise RelayError(400, "STORE_PATH_OVERLAP_REFUSED")
        corr_id = _file_identity(
            _check_safe_existing_file(self.correlation_path, error_code="INVALID_CORRELATION_PATH")
        )
        adm_id = _file_identity(
            _check_safe_existing_file(self.admission_path, error_code="INVALID_ADMISSION_PATH")
        )
        if corr_id is not None and adm_id is not None and corr_id == adm_id:
            raise RelayError(400, "STORE_PATH_OVERLAP_REFUSED")
        master_bytes = bytes(self.admission_master_secret)
        hmac_bytes = self.hmac_secret.encode("utf-8")
        if hmac.compare_digest(hmac_bytes, master_bytes):
            raise RelayError(400, "SECRET_COLLISION_REFUSED")
        if self.reconciliation_secret is not None:
            if (
                type(self.reconciliation_secret) is not str
                or not self.reconciliation_secret
                or "\r" in self.reconciliation_secret
                or "\n" in self.reconciliation_secret
            ):
                raise RelayError(400, "INVALID_RECONCILIATION_SECRET")
            rec_bytes = self.reconciliation_secret.encode("utf-8")
            if hmac.compare_digest(rec_bytes, hmac_bytes) or hmac.compare_digest(
                rec_bytes, master_bytes
            ):
                raise RelayError(400, "RECONCILIATION_SECRET_REUSE_REFUSED")
        if type(self.dispatcher_mode) is not str or self.dispatcher_mode not in ALLOWED_DISPATCHER_MODES:
            raise RelayError(400, "INVALID_DISPATCHER_MODE")
        if not isinstance(self.dispatcher_allowlist, tuple):
            raise RelayError(400, "INVALID_DISPATCHER_ALLOWLIST")
        for adapter in self.dispatcher_allowlist:
            if type(adapter) is not str or not adapter.strip():
                raise RelayError(400, "INVALID_DISPATCHER_ALLOWLIST")
            non_empty_id(adapter, "INVALID_DISPATCHER_ALLOWLIST")
        if self.dispatcher_mode == "pinned":
            if not self.dispatcher_allowlist:
                raise RelayError(400, "DISPATCHER_ALLOWLIST_REQUIRED")
            if self.dispatcher_adapter_id is None or type(self.dispatcher_adapter_id) is not str or not self.dispatcher_adapter_id.strip():
                raise RelayError(400, "DISPATCHER_ADAPTER_REQUIRED")
            non_empty_id(self.dispatcher_adapter_id, "DISPATCHER_ADAPTER_REQUIRED")
            if self.dispatcher_adapter_id not in self.dispatcher_allowlist:
                raise RelayError(400, "DISPATCHER_ADAPTER_NOT_ALLOWLISTED")
        elif self.dispatcher_adapter_id is not None:
            raise RelayError(400, "DISPATCHER_MODE_CONFLICT")

    def __repr__(self) -> str:
        return (
            "ReceiverEndpointConfig("
            f"enabled={self.enabled!r}, "
            f"host={self.host!r}, "
            f"port={self.port!r}, "
            f"webhook_path={self.webhook_path!r}, "
            f"hmac_header_name={self.hmac_header_name!r}, "
            f"tolerance_s={self.tolerance_s!r}, "
            f"max_payload_bytes={self.max_payload_bytes!r}, "
            f"room_id={self.room_id!r}, "
            f"lineage_epoch={self.lineage_epoch!r}, "
            "hmac_secret='<redacted>', admission_master_secret='<redacted>', "
            f"reconciliation_secret={'<redacted>' if self.reconciliation_secret is not None else None!r}, "
            f"dispatcher_mode={self.dispatcher_mode!r})"
        )

    @classmethod
    def from_mapping(
        cls,
        env: Mapping[str, str],
        *,
        enabled_override: bool | None = None,
    ) -> "ReceiverEndpointConfig":
        """Build validated config from an env mapping (fail-closed defaults)."""
        hmac_secret, hmac_id = _load_distinct_secret_with_id(
            env,
            file_key="CREWSTEW_RECEIVER_HMAC_SECRET_FILE",
            value_keys=("CREWSTEW_RECEIVER_HMAC_SECRET", "GROKBOT_WEBHOOK_HMAC_SECRET"),
            missing_code="MISSING_HMAC_SECRET",
            file_error_code="INVALID_HMAC_SECRET_FILE",
            required=True,
        )
        assert hmac_secret is not None

        raw_master, master_id = _load_distinct_secret_with_id(
            env,
            file_key="CREWSTEW_ADMISSION_MASTER_SECRET_FILE",
            value_keys=("CREWSTEW_ADMISSION_MASTER_SECRET",),
            missing_code="INVALID_ADMISSION_SECRET",
            file_error_code="INVALID_ADMISSION_SECRET_FILE",
            required=True,
        )
        assert raw_master is not None
        admission_master_secret = raw_master.encode("utf-8")

        reconciliation_secret, rec_id = _load_distinct_secret_with_id(
            env,
            file_key="CREWSTEW_RECONCILIATION_SECRET_FILE",
            value_keys=("CREWSTEW_RECONCILIATION_SECRET",),
            missing_code="INVALID_RECONCILIATION_SECRET",
            file_error_code="INVALID_RECONCILIATION_SECRET_FILE",
            required=False,
        )

        corr_raw = env.get("CREWSTEW_CORRELATION_PATH", "").strip()
        adm_raw = env.get("CREWSTEW_ADMISSION_PATH", "").strip()
        if not corr_raw:
            raise RelayError(400, "MISSING_CORRELATION_PATH")
        if not adm_raw:
            raise RelayError(400, "MISSING_ADMISSION_PATH")
        corr_canonical = _validate_canonical_abs_path(corr_raw, error_code="INVALID_CORRELATION_PATH")
        adm_canonical = _validate_canonical_abs_path(adm_raw, error_code="INVALID_ADMISSION_PATH")

        secret_ids = [ident for ident in (hmac_id, master_id, rec_id) if ident is not None]
        if len(secret_ids) != len(set(secret_ids)):
            raise RelayError(400, "SECRET_FILE_ALIAS_REFUSED")
        corr_st_id = _file_identity(
            _check_safe_existing_file(corr_canonical, error_code="INVALID_CORRELATION_PATH")
        )
        adm_st_id = _file_identity(
            _check_safe_existing_file(adm_canonical, error_code="INVALID_ADMISSION_PATH")
        )
        store_ids = [ident for ident in (corr_st_id, adm_st_id) if ident is not None]
        if len(store_ids) != len(set(store_ids)):
            raise RelayError(400, "STORE_PATH_OVERLAP_REFUSED")
        if set(secret_ids) & set(store_ids):
            raise RelayError(400, "FILE_IDENTITY_COLLISION_REFUSED")

        host = env.get("CREWSTEW_RECEIVER_HOST", "").strip() or DEFAULT_BIND_HOST
        port = _parse_bounded_int(
            env.get("CREWSTEW_RECEIVER_PORT"),
            default=DEFAULT_BIND_PORT,
            low=0,
            high=65535,
            code="INVALID_BIND_PORT",
        )
        enabled = (
            enabled_override
            if enabled_override is not None
            else _parse_bool(env.get("CREWSTEW_RECEIVER_ENABLED"), default=False)
        )
        webhook_path = env.get("CREWSTEW_RECEIVER_PATH", "").strip() or DEFAULT_WEBHOOK_PATH
        hmac_header_name = (
            env.get("CREWSTEW_RECEIVER_HMAC_HEADER", "").strip()
            or env.get("GROKBOT_WEBHOOK_HMAC_HEADER", "").strip()
            or DEFAULT_HMAC_HEADER
        )
        tolerance_s = _parse_bounded_int(
            env.get("CREWSTEW_RECEIVER_TOLERANCE_S"),
            default=DEFAULT_TOLERANCE_S,
            low=0,
            high=MAX_TOLERANCE_S,
            code="INVALID_TOLERANCE_S",
        )
        max_payload_bytes = _parse_bounded_int(
            env.get("CREWSTEW_RECEIVER_MAX_PAYLOAD_BYTES"),
            default=DEFAULT_MAX_PAYLOAD_BYTES,
            low=MIN_PAYLOAD_BYTES,
            high=HARD_MAX_PAYLOAD_BYTES,
            code="INVALID_MAX_PAYLOAD_BYTES",
        )
        room_id = env.get("CREWSTEW_RECEIVER_ROOM_ID", "").strip() or DEFAULT_ROOM_ID
        lineage_epoch = env.get("CREWSTEW_LINEAGE_EPOCH", "").strip() or "v1"
        auto_issue = _parse_bool(env.get("CREWSTEW_AUTO_ISSUE_ADMISSION"), default=True)
        auto_advance = _parse_bool(env.get("CREWSTEW_AUTO_ADVANCE_STAGES"), default=False)
        dispatcher_mode = (env.get("CREWSTEW_DISPATCHER_MODE", "").strip().lower()) or "none"
        raw_allowlist = env.get("CREWSTEW_DISPATCHER_ALLOWLIST", "").strip()
        dispatcher_allowlist = tuple(
            item.strip() for item in raw_allowlist.split(",") if item.strip()
        )
        raw_adapter_id = env.get("CREWSTEW_DISPATCHER_ADAPTER_ID", "").strip()
        dispatcher_adapter_id = raw_adapter_id or None

        return cls(
            hmac_secret=hmac_secret,
            correlation_path=corr_canonical,
            admission_path=adm_canonical,
            admission_master_secret=admission_master_secret,
            host=host,
            port=port,
            enabled=enabled,
            webhook_path=webhook_path,
            hmac_header_name=hmac_header_name,
            tolerance_s=tolerance_s,
            max_payload_bytes=max_payload_bytes,
            room_id=room_id,
            lineage_epoch=lineage_epoch,
            auto_issue_admission=auto_issue,
            auto_advance_stages=auto_advance,
            reconciliation_secret=reconciliation_secret,
            dispatcher_mode=dispatcher_mode,
            dispatcher_allowlist=dispatcher_allowlist,
            dispatcher_adapter_id=dispatcher_adapter_id,
        )

    @classmethod
    def from_env(
        cls,
        *,
        env_file: str | Path | None = None,
        environ: Mapping[str, str] | None = None,
        enabled_override: bool | None = None,
    ) -> "ReceiverEndpointConfig":
        """Load config from optional 0600 dotenv file overridden by process env."""
        merged: dict[str, str] = {}
        if env_file is not None:
            merged.update(parse_env_file(env_file))
        source = os.environ if environ is None else environ
        for key, value in source.items():
            if key.startswith(("CREWSTEW_", "GROKBOT_WEBHOOK_")):
                merged[key] = value
        return cls.from_mapping(merged, enabled_override=enabled_override)


class ReceiverEndpointService:
    """Thread-safe coordinator wiring HMAC verification, admission, and correlation."""

    def __init__(
        self,
        config: ReceiverEndpointConfig,
        *,
        correlation_store: ReceiverCorrelationStore | None = None,
        admission_authority: AdmissionAuthority | None = None,
        dispatch_fn: DispatchFn | None = None,
        dispatch_adapter_id: str | None = None,
        proof_provider: ProofProviderFn | None = None,
        reconciliation_secret: str | None = None,
        allow_delivery_secret_fallback: bool = False,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.config = config
        self._clock: Callable[[], float] = clock or time.time
        self._dispatcher_allowlist: tuple[str, ...] = tuple(config.dispatcher_allowlist)
        if config.dispatcher_mode in ("none", "poll_only"):
            if dispatch_fn is not None or dispatch_adapter_id is not None:
                raise RelayError(400, "DISPATCHER_MODE_CONFLICT")
            self._dispatch_fn: DispatchFn | None = None
            self._dispatcher_adapter_id: str | None = None
        else:
            # config.dispatcher_mode == "pinned"
            if dispatch_fn is None or not callable(dispatch_fn):
                raise RelayError(400, "DISPATCHER_REQUIRED")
            effective_adapter = (
                dispatch_adapter_id
                if dispatch_adapter_id is not None
                else config.dispatcher_adapter_id
            )
            if (
                config.dispatcher_adapter_id is not None
                and dispatch_adapter_id is not None
                and dispatch_adapter_id != config.dispatcher_adapter_id
            ):
                raise RelayError(400, "DISPATCHER_ADAPTER_MISMATCH")
            if (
                effective_adapter is None
                or type(effective_adapter) is not str
                or effective_adapter not in self._dispatcher_allowlist
            ):
                raise RelayError(400, "DISPATCHER_ADAPTER_NOT_ALLOWLISTED")
            self._dispatch_fn = dispatch_fn
            self._dispatcher_adapter_id = effective_adapter
        self._proof_provider = proof_provider
        if type(allow_delivery_secret_fallback) is not bool:
            raise RelayError(400, "INVALID_RECONCILIATION_SECRET")
        effective_reconciliation_secret = (
            reconciliation_secret
            if reconciliation_secret is not None
            else config.reconciliation_secret
        )
        if effective_reconciliation_secret is not None:
            if (
                type(effective_reconciliation_secret) is not str
                or not effective_reconciliation_secret
                or "\r" in effective_reconciliation_secret
                or "\n" in effective_reconciliation_secret
            ):
                raise RelayError(400, "INVALID_RECONCILIATION_SECRET")
            rec_bytes = effective_reconciliation_secret.encode("utf-8")
            if hmac.compare_digest(rec_bytes, config.hmac_secret.encode("utf-8")) or hmac.compare_digest(
                rec_bytes, bytes(config.admission_master_secret)
            ):
                raise RelayError(400, "RECONCILIATION_SECRET_REUSE_REFUSED")
            self._reconciliation_secret: bytes | None = rec_bytes
            self._reconciliation_secret_separated = True
            self._reconciliation_key_scope: str | None = "SEPARATE_SECRET"
        elif allow_delivery_secret_fallback:
            # Explicit opt-in internal trusted-seam fallback only; records created
            # with this fallback are labeled DELIVERY_SECRET_FALLBACK and
            # reconciliation_verified=False.
            self._reconciliation_secret = config.hmac_secret.encode("utf-8")
            self._reconciliation_secret_separated = False
            self._reconciliation_key_scope = "DELIVERY_SECRET_FALLBACK"
        else:
            # Fail closed by default: reconciliation requires a separate non-delivery
            # secret unless the caller explicitly opts into the fallback seam.
            self._reconciliation_secret = None
            self._reconciliation_secret_separated = False
            self._reconciliation_key_scope = None
        self._lock = threading.Lock()
        self._counters: dict[str, int] = {
            "requestsTotal": 0,
            "acceptedTotal": 0,
            "duplicatesTotal": 0,
            "rejectedTotal": 0,
            "errorsTotal": 0,
        }
        self._last_accepted_at: float | None = None

        self.correlation_store = (
            correlation_store
            if correlation_store is not None
            else ReceiverCorrelationStore(config.correlation_path, clock=self._clock)
        )
        expected_ledger_id = _get_store_ledger_id(self.correlation_store)

        if admission_authority is not None:
            if (
                admission_authority.ledger_id is not None
                and not hmac.compare_digest(admission_authority.ledger_id, expected_ledger_id)
            ):
                raise RelayError(409, "ADMISSION_LINEAGE_MISMATCH")
            if admission_authority.lineage_epoch != config.lineage_epoch:
                raise RelayError(409, "ADMISSION_LINEAGE_MISMATCH")
            self.admission_authority = admission_authority
        else:
            self.admission_authority = AdmissionAuthority(
                config.admission_path,
                master_secret=config.admission_master_secret,
                lineage_epoch=config.lineage_epoch,
                ledger_id=expected_ledger_id,
                clock=self._clock,
            )
        self._ledger_id = expected_ledger_id

    def _now(self) -> float:
        now = self._clock()
        if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
            raise RelayError(500, "INVALID_CLOCK")
        return float(now)

    def _inc(self, key: str) -> None:
        with self._lock:
            self._counters[key] += 1

    def _record_accepted(self, ts: float) -> None:
        with self._lock:
            self._counters["acceptedTotal"] += 1
            self._last_accepted_at = round(ts, 6)

    def health_payload(self) -> dict[str, Any]:
        """Return redacted liveness/readiness payload (zero secrets, zero digests)."""
        ready = True
        persisted = False
        lineage_bound = False
        try:
            corr_ledger_id = self.correlation_store.verify_integrity()
            corr_ok = (
                self.correlation_store.path is not None
                and self.correlation_store.path.exists()
                and hmac.compare_digest(corr_ledger_id, self._ledger_id)
            )
            adm_summary = self.admission_authority.summary()
            adm_ledger_id = adm_summary.get("ledger_id")
            adm_ok = self.admission_authority.path.exists()
            lineage_bound = (
                isinstance(adm_ledger_id, str)
                and hmac.compare_digest(adm_ledger_id, self._ledger_id)
                and hmac.compare_digest(adm_ledger_id, corr_ledger_id)
            )
            persisted = bool(corr_ok and adm_ok)
        except (OSError, RelayError):
            ready = False
            persisted = False
            lineage_bound = False
        executor_ready = self._dispatch_fn is not None
        fully_ready = ready and persisted and lineage_bound and self.config.enabled
        if not ready:
            status = "DEGRADED"
        elif not (persisted and lineage_bound):
            status = "NOT_READY"
        else:
            status = "OK"
        return {
            "status": status,
            "service": "crewstew-receiver",
            "enabled": self.config.enabled,
            "mode": "loopback_only",
            "ready": fully_ready,
            "persisted": persisted,
            "lineageBound": lineage_bound,
            "executorReady": executor_ready,
            "readinessMode": "executable" if executor_ready else "receipt_only",
            "correlationSchema": CORRELATION_SCHEMA,
            "admissionSchema": ADMISSION_SCHEMA,
        }

    def status_payload(self) -> dict[str, Any]:
        """Return redacted operational status & aggregate counters."""
        with self._lock:
            counters = dict(self._counters)
            last_accepted_at = self._last_accepted_at
        corr = self.correlation_store.summary()
        adm = self.admission_authority.summary()
        return {
            "status": "OK",
            "service": "crewstew-receiver",
            "enabled": self.config.enabled,
            "mode": "loopback_only",
            "roomId": self.config.room_id,
            "lineageEpoch": self.config.lineage_epoch,
            "ledgerIdPrefix": _truncate_digest(adm.get("ledger_id")) or "unbound",
            "configuredReconciliationKeyScope": self._reconciliation_key_scope or "UNCONFIGURED",
            "reconciliationKeyScope": self._reconciliation_key_scope or "UNCONFIGURED",
            "dispatcherStatus": (
                "PINNED"
                if (
                    self.config.dispatcher_mode == "pinned"
                    and self._dispatch_fn is not None
                    and self._dispatcher_adapter_id in self._dispatcher_allowlist
                )
                else ("POLL_ONLY" if self.config.dispatcher_mode == "poll_only" else "NO_DISPATCHER")
            ),
            "counters": counters,
            "lastAcceptedAt": last_accepted_at,
            "correlation": {
                "schema": corr["schema"],
                "recordCount": corr["record_count"],
                "tombstoneCount": corr["tombstone_count"],
                "totalDuplicates": corr["total_duplicates"],
                "stageCounts": corr["stage_counts"],
                "persisted": corr["persisted"],
            },
            "admission": {
                "schema": adm["schema"],
                "recordCount": adm["record_count"],
                "preparedCount": adm["prepared_count"],
                "consumedCount": adm["consumed_count"],
                "maxRecords": adm["max_records"],
                "persisted": adm["persisted"],
            },
        }

    def handle_delivery(
        self,
        *,
        headers: Mapping[str, str],
        raw_body: bytes,
    ) -> tuple[int, dict[str, Any]]:
        """Authenticate, admit, correlate, and advance one webhook delivery."""
        self._inc("requestsTotal")
        if not self.config.enabled:
            self._inc("rejectedTotal")
            return 503, {"status": "ERROR", "code": "RECEIVER_DISABLED"}

        if len(raw_body) > self.config.max_payload_bytes:
            self._inc("rejectedTotal")
            return 413, {"status": "ERROR", "code": "PAYLOAD_TOO_LARGE"}

        try:
            now = self._now()
            verify_grokbot_signature(
                headers=headers,
                raw_body=raw_body,
                secret=self.config.hmac_secret,
                header_name=self.config.hmac_header_name,
                now=now,
                tolerance_s=self.config.tolerance_s,
            )
            envelope, event_id, seq = parse_and_validate_webhook_json(raw_body)

            # Fail closed on missing/corrupt/symlinked correlation stores before any mutation.
            # On a brand-new uninitialized store, ensure_persisted() atomically creates the
            # ledger generation once; once initialized, an absent file raises 503
            # CORRELATION_STORE_MISSING and is never recreated.
            self.correlation_store.ensure_persisted()

            recovery = self.correlation_store.evaluate_recovery_state(
                event_id,
                sender_dispatched=True,
            )
            classification = recovery["classification"]
            is_existing = recovery["stage"] is not None or classification in (
                RECOVERY_TOMBSTONED_HOLD,
                RECOVERY_HORIZON_EXPIRED_HOLD,
            )

            proof: AdmissionProof | None = None
            if not is_existing:
                if self._proof_provider is not None:
                    proof = self._proof_provider(self.config.room_id, event_id, envelope)
                elif self.config.auto_issue_admission and classification != RECOVERY_HISTORY_EXHAUSTED_HOLD:
                    proof = self.admission_authority.issue_admission(
                        room_id=self.config.room_id,
                        event_id=event_id,
                    )

            receipt = self.admission_authority.admit_receipt(
                self.correlation_store,
                room_id=self.config.room_id,
                event_id=event_id,
                proof=proof,
            )

            if receipt.duplicate:
                self._inc("duplicatesTotal")
                dup_payload: dict[str, Any] = {
                    "status": "DUPLICATE",
                    "code": "DUPLICATE_EVENT",
                    "idempotentReplay": True,
                    "seq": seq,
                    "eventDigest": _truncate_digest(receipt.event_digest),
                    "stage": receipt.stage,
                    "duplicate": True,
                    "duplicateCount": receipt.duplicate_count,
                    "terminalStatus": receipt.terminal_status,
                    "replyDelivered": bool(receipt.stage == STAGE_REPLY),
                }
                if receipt.terminal_status == "UNCERTAIN":
                    dup_payload["dispatchOutcome"] = "UNCERTAIN"
                if receipt.reconciliation_key_scope is not None or receipt.reconciliation_verified is not None:
                    dup_payload["reconciliationKeyScope"] = receipt.reconciliation_key_scope or "LEGACY_UNKNOWN"
                    dup_payload["reconciliationVerified"] = bool(receipt.reconciliation_verified)
                    if receipt.reconciliation_unverified_legacy:
                        dup_payload["reconciliationUnverifiedLegacy"] = True
                return 200, dup_payload

            dispatch_outcome: str | None = None
            reply_delivered = False
            if (
                self.config.dispatcher_mode == "pinned"
                and self._dispatch_fn is not None
                and self._dispatcher_adapter_id in self._dispatcher_allowlist
            ):
                receipt = self.correlation_store.advance_stage(event_id, STAGE_ACK)
                receipt = self.correlation_store.advance_stage(event_id, STAGE_START)
                try:
                    candidate = self._dispatch_fn(envelope)
                except Exception:
                    terminal_status = "UNCERTAIN"
                    dispatch_outcome = "UNCERTAIN"
                else:
                    if isinstance(candidate, dict):
                        cand_status = candidate.get("status")
                        reply_delivered = bool(candidate.get("reply_delivered") is True)
                        terminal_status = (
                            cand_status
                            if isinstance(cand_status, str) and cand_status in TERMINAL_STATUSES
                            else "UNCERTAIN"
                        )
                    elif candidate is None:
                        terminal_status = "UNCERTAIN"
                    elif isinstance(candidate, str) and candidate in TERMINAL_STATUSES:
                        terminal_status = candidate
                    else:
                        terminal_status = "UNCERTAIN"
                    dispatch_outcome = terminal_status
                receipt = self.correlation_store.advance_stage(
                    event_id,
                    STAGE_TERMINAL,
                    terminal_status=terminal_status,
                )
                # Only advance to STAGE_REPLY when explicit reply delivery evidence is provided.
                if terminal_status == "COMPLETED" and reply_delivered:
                    receipt = self.correlation_store.advance_stage(event_id, STAGE_REPLY)
            elif self.config.auto_advance_stages:
                # Without a real dispatcher, only record ACK; never fabricate START/COMPLETED/REPLY.
                receipt = self.correlation_store.advance_stage(event_id, STAGE_ACK)
                dispatch_outcome = (
                    "POLL_ONLY" if self.config.dispatcher_mode == "poll_only" else "NO_DISPATCHER"
                )
            else:
                dispatch_outcome = (
                    "POLL_ONLY" if self.config.dispatcher_mode == "poll_only" else "UNCONFIGURED"
                )

            self._record_accepted(self._now())
            resp_payload: dict[str, Any] = {
                "status": "ACCEPTED",
                "seq": seq,
                "eventDigest": _truncate_digest(receipt.event_digest),
                "stage": receipt.stage,
                "duplicate": False,
                "duplicateCount": receipt.duplicate_count,
                "terminalStatus": receipt.terminal_status,
                "replyDelivered": bool(receipt.stage == STAGE_REPLY),
            }
            if dispatch_outcome is not None:
                resp_payload["dispatchOutcome"] = dispatch_outcome
            return 200, resp_payload
        except RelayError as exc:
            if exc.status in (409,) and exc.code in {
                "CORRELATION_REPLAY_TOMBSTONED",
                "CORRELATION_REPLAY_HORIZON_EXPIRED",
            }:
                self._inc("duplicatesTotal")
            elif exc.status >= 500:
                self._inc("errorsTotal")
            else:
                self._inc("rejectedTotal")
            return exc.status, {"status": "ERROR", "code": exc.code}
        except Exception:
            self._inc("errorsTotal")
            return 500, {"status": "ERROR", "code": "INTERNAL_ERROR"}

    def compute_reconciliation_evidence_mac(
        self,
        event_id: str,
        *,
        resolved_status: str,
        authority_id: str,
        reply_delivered: bool = False,
    ) -> str:
        """Compute HMAC-SHA256 evidence MAC bound to this receiver's ledger and key.

        Uses the separate ``reconciliation_secret`` when configured. Without a
        separate secret, falls back to the delivery HMAC key as an internal
        trusted seam only (not independent operator/receiver origin proof).
        """
        if self._reconciliation_secret is None:
            raise RelayError(403, "RECONCILIATION_SECRET_REQUIRED")
        ledger_id = self.correlation_store.verify_integrity()
        return compute_reconciliation_mac(
            self._reconciliation_secret,
            ledger_id=ledger_id,
            event_digest=hash_event_id(event_id),
            resolved_status=resolved_status,
            authority_id=authority_id.strip() if isinstance(authority_id, str) else "",
            reply_delivered=reply_delivered,
        )

    def reconcile_uncertain_event(
        self,
        event_id: str,
        *,
        resolved_status: str,
        authority_id: str,
        evidence_mac: str,
        reply_delivered: bool = False,
    ) -> dict[str, Any]:
        """Authenticated atomic monotonic reconciliation for an ``UNCERTAIN`` event.

        Requires HMAC-bound ``evidence_mac`` over ``(ledger_id, event_digest,
        resolved_status, authority_id, reply_delivered)`` and commits ``STAGE_REPLY``
        in the same transaction when ``resolved_status == "COMPLETED"`` and
        ``reply_delivered is True``.
        """
        if self._reconciliation_secret is None or self._reconciliation_key_scope is None:
            raise RelayError(403, "RECONCILIATION_SECRET_REQUIRED")
        self.correlation_store.verify_integrity()
        receipt = self.correlation_store.reconcile_uncertain(
            event_id,
            resolved_status=resolved_status,
            authority_id=authority_id,
            reconciliation_secret=self._reconciliation_secret,
            evidence_mac=evidence_mac,
            reply_delivered=reply_delivered,
            reconciliation_key_scope=self._reconciliation_key_scope,
        )
        return {
            "status": "RECONCILED",
            "eventDigest": _truncate_digest(receipt.event_digest),
            "stage": receipt.stage,
            "terminalStatus": receipt.terminal_status,
            "replyDelivered": bool(receipt.stage == STAGE_REPLY),
            "reconciliationKeyScope": self._reconciliation_key_scope,
            "reconciliationVerified": bool(self._reconciliation_key_scope == "SEPARATE_SECRET"),
            "updatedAt": receipt.updated_at,
        }



def make_handler_class(service: ReceiverEndpointService) -> type[BaseHTTPRequestHandler]:
    """Build a ``BaseHTTPRequestHandler`` subclass bound to ``service``."""

    class ReceiverHTTPRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "crewstew-receiver/1.0"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Suppress default stderr request logging so paths/headers never leak.
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = (
                json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=False) + "\n"
            ).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", _JSON_CONTENT_TYPE)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _route_path(self) -> str:
            return urlsplit(self.path).path

        def do_GET(self) -> None:  # noqa: N802
            path = self._route_path()
            if path == service.config.health_path:
                payload = service.health_payload()
                self._send_json(200 if payload["status"] == "OK" else 503, payload)
                return
            if path == service.config.status_path:
                self._send_json(200, service.status_payload())
                return
            if path == service.config.webhook_path:
                self._send_json(405, {"status": "ERROR", "code": "METHOD_NOT_ALLOWED"})
                return
            self._send_json(404, {"status": "ERROR", "code": "NOT_FOUND"})

        def do_POST(self) -> None:  # noqa: N802
            path = self._route_path()
            if path in (service.config.health_path, service.config.status_path):
                self._send_json(405, {"status": "ERROR", "code": "METHOD_NOT_ALLOWED"})
                return
            if path != service.config.webhook_path:
                self._send_json(404, {"status": "ERROR", "code": "NOT_FOUND"})
                return

            if self.headers.get("Transfer-Encoding") is not None:
                self._send_json(400, {"status": "ERROR", "code": "TRANSFER_ENCODING_REFUSED"})
                return

            raw_cl = self.headers.get("Content-Length")
            if raw_cl is None:
                self._send_json(411, {"status": "ERROR", "code": "CONTENT_LENGTH_REQUIRED"})
                return
            cleaned_cl = raw_cl.strip()
            if not _ASCII_NONNEG_INT_RE.match(cleaned_cl):
                self._send_json(400, {"status": "ERROR", "code": "INVALID_CONTENT_LENGTH"})
                return
            content_length = int(cleaned_cl)
            if content_length > service.config.max_payload_bytes:
                service._inc("requestsTotal")
                service._inc("rejectedTotal")
                self._send_json(413, {"status": "ERROR", "code": "PAYLOAD_TOO_LARGE"})
                return

            raw_body = self.rfile.read(content_length) if content_length > 0 else b""
            if len(raw_body) != content_length:
                self._send_json(400, {"status": "ERROR", "code": "INCOMPLETE_BODY"})
                return

            header_map = {key: value for key, value in self.headers.items()}
            status, payload = service.handle_delivery(headers=header_map, raw_body=raw_body)
            self._send_json(status, payload)

        def do_PUT(self) -> None:  # noqa: N802
            self._send_json(405, {"status": "ERROR", "code": "METHOD_NOT_ALLOWED"})

        def do_DELETE(self) -> None:  # noqa: N802
            self._send_json(405, {"status": "ERROR", "code": "METHOD_NOT_ALLOWED"})

        def do_PATCH(self) -> None:  # noqa: N802
            self._send_json(405, {"status": "ERROR", "code": "METHOD_NOT_ALLOWED"})

    return ReceiverHTTPRequestHandler


class LoopbackReceiverHTTPServer(ThreadingHTTPServer):
    """Loopback-only ``ThreadingHTTPServer`` refusing public interface binds."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, service: ReceiverEndpointService) -> None:
        if not _is_loopback_host(service.config.host):
            raise RelayError(400, "NON_LOOPBACK_BIND_REFUSED")
        self.service = service
        handler_cls = make_handler_class(service)
        super().__init__((service.config.host, service.config.port), handler_cls)


def create_receiver_server(
    config: ReceiverEndpointConfig,
    *,
    correlation_store: ReceiverCorrelationStore | None = None,
    admission_authority: AdmissionAuthority | None = None,
    dispatch_fn: DispatchFn | None = None,
    dispatch_adapter_id: str | None = None,
    proof_provider: ProofProviderFn | None = None,
    reconciliation_secret: str | None = None,
    allow_delivery_secret_fallback: bool = False,
    clock: Callable[[], float] | None = None,
) -> LoopbackReceiverHTTPServer:
    """Create a loopback-only HTTP server wired to admission + correlation stores."""
    service = ReceiverEndpointService(
        config,
        correlation_store=correlation_store,
        admission_authority=admission_authority,
        dispatch_fn=dispatch_fn,
        dispatch_adapter_id=dispatch_adapter_id,
        proof_provider=proof_provider,
        reconciliation_secret=reconciliation_secret,
        allow_delivery_secret_fallback=allow_delivery_secret_fallback,
        clock=clock,
    )
    return LoopbackReceiverHTTPServer(service)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Disabled-by-default, loopback-only CrewStew HTTP receiver adapter (stdlib only).",
    )
    parser.add_argument("--env-file", help="Path to 0600 env file outside git.")
    parser.add_argument("--opt-in", help=f"Required opt-in token ({RECEIVER_OPT_IN_TOKEN}) to bind.")
    parser.add_argument(
        "--reconciliation-secret-file",
        help="Path to dedicated 0600 reconciliation secret file (distinct from delivery & admission secrets).",
    )
    parser.add_argument(
        "--admission-master-secret-file",
        help="Path to dedicated 0600 admission master secret file.",
    )
    parser.add_argument(
        "--correlation-path",
        help="Explicit path to correlation store JSON file.",
    )
    parser.add_argument(
        "--admission-path",
        help="Explicit path to admission authority store JSON file.",
    )
    parser.add_argument(
        "--poll-only",
        action="store_true",
        help="Explicitly allow serving without a pinned dispatcher (records ACK at most).",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check-config", action="store_true", help="Validate config without binding.")
    mode.add_argument("--serve", action="store_true", help="Serve on configured loopback host/port.")
    mode.add_argument(
        "--provision-secret-file",
        help="Exclusively create (O_CREAT|O_EXCL, 0600) a new secret file with zero stdout secret output.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.provision_secret_file:
            provision_secret_file(args.provision_secret_file)
            print(
                json.dumps(
                    {"status": "OK", "provisioned": True, "mode": "0600"},
                    sort_keys=True,
                    allow_nan=False,
                )
            )
            return 0

        merged_env: dict[str, str] = {}
        if args.env_file is not None:
            merged_env.update(parse_env_file(args.env_file))
        for key, value in os.environ.items():
            if key.startswith(("CREWSTEW_", "GROKBOT_WEBHOOK_")):
                merged_env[key] = value
        if args.reconciliation_secret_file:
            merged_env.pop("CREWSTEW_RECONCILIATION_SECRET", None)
            merged_env["CREWSTEW_RECONCILIATION_SECRET_FILE"] = args.reconciliation_secret_file
        if args.admission_master_secret_file:
            merged_env.pop("CREWSTEW_ADMISSION_MASTER_SECRET", None)
            merged_env["CREWSTEW_ADMISSION_MASTER_SECRET_FILE"] = args.admission_master_secret_file
        if args.correlation_path:
            merged_env["CREWSTEW_CORRELATION_PATH"] = args.correlation_path
        if args.admission_path:
            merged_env["CREWSTEW_ADMISSION_PATH"] = args.admission_path
        if args.poll_only:
            merged_env["CREWSTEW_DISPATCHER_MODE"] = "poll_only"

        config = ReceiverEndpointConfig.from_mapping(merged_env)
        if args.check_config:
            print(
                json.dumps(
                    {
                        "status": "OK",
                        "enabled": config.enabled,
                        "host": config.host,
                        "port": config.port,
                        "webhookPath": config.webhook_path,
                        "hmacHeaderName": config.hmac_header_name,
                        "toleranceS": config.tolerance_s,
                        "maxPayloadBytes": config.max_payload_bytes,
                        "roomId": config.room_id,
                        "lineageEpoch": config.lineage_epoch,
                        "autoIssueAdmission": config.auto_issue_admission,
                        "autoAdvanceStages": config.auto_advance_stages,
                        "configuredReconciliationKeyScope": (
                            "SEPARATE_SECRET"
                            if config.reconciliation_secret is not None
                            else "UNCONFIGURED"
                        ),
                        "dispatcherMode": config.dispatcher_mode,
                    },
                    sort_keys=True,
                    allow_nan=False,
                )
            )
            return 0

        if not config.enabled:
            raise RelayError(403, "RECEIVER_DISABLED")
        if args.opt_in != RECEIVER_OPT_IN_TOKEN:
            raise RelayError(403, "OPT_IN_REQUIRED")
        if config.dispatcher_mode != "poll_only":
            raise RelayError(403, "DISPATCHER_REQUIRED")

        server = create_receiver_server(
            config,
            reconciliation_secret=config.reconciliation_secret,
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0
    except RelayError as exc:
        print(
            json.dumps({"status": "ERROR", "code": exc.code}, sort_keys=True, allow_nan=False),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
