"""Persistent, digest-only webhook replay-prevention store (zero external deps).

Plugs directly into ``webhook_verify.verify_standard_webhook(..., dedupe_check=...)``
and ``webhook_verify.verify_bearer_webhook(..., dedupe_check=...)``.

Security & durability properties:
- Stores ONLY ``SHA-256(event_id)`` hex digests mapped to UTC epoch timestamps
  (schema ``ldw-webhook-dedupe-v1``); raw ``webhook-id`` / ``event_id`` strings
  and webhook payload bodies are never persisted to disk.
- Bounded TTL pruning (default ``600s``, 2x Standard Webhooks' ``300s`` skew
  window) and bounded capacity (default ``4096`` entries, oldest-first eviction).
- POSIX symlink-safe advisory locking via ``posix_open_safe.advisory_file_lock``
  and crash-safe ``0600`` atomic replacement via ``atomic_write_bytes``.
- Refuses symlinks, non-regular files, widened permissions (group/other bits),
  duplicate JSON keys, and malformed schemas on load (fail-closed).
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import threading
import time
from pathlib import Path
from typing import Any

from posix_open_safe import advisory_file_lock, atomic_write_bytes
from relay_common import RelayError

DEDUPE_SCHEMA = "ldw-webhook-dedupe-v1"
DEFAULT_TTL_S = 600.0
DEFAULT_MAX_ENTRIES = 4096
DEFAULT_LOCK_TIMEOUT_S = 5.0


def hash_event_id(event_id: str) -> str:
    """Return canonical lowercase SHA-256 hex digest for a webhook/event ID."""
    if type(event_id) is not str or not event_id.strip():
        raise RelayError(400, "INVALID_WEBHOOK_EVENT_ID")
    return hashlib.sha256(event_id.strip().encode("utf-8")).hexdigest()


def _is_sha256_hex(value: Any) -> bool:
    return (
        type(value) is str
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise RelayError(400, "WEBHOOK_DEDUPE_DUPLICATE_KEY")
        out[k] = v
    return out


def _reject_nonfinite_constant(token: str) -> Any:
    raise RelayError(400, "WEBHOOK_DEDUPE_TIMESTAMP_INVALID")


def _read_regular_private_bytes(path: Path) -> bytes:
    """Read a regular non-symlink file refusing widened POSIX permissions."""
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if getattr(exc, "errno", None) == 40:  # ELOOP on Linux
            raise RelayError(403, "SYMLINK_REFUSED") from exc
        raise RelayError(403, "WEBHOOK_DEDUPE_OPEN_FAILED") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RelayError(403, "NON_REGULAR_FILE_REFUSED")
        if os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o077):
            raise RelayError(403, "WIDENED_PERMISSIONS_REFUSED")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            return fh.read()
    finally:
        os.close(fd)


class WebhookDedupeStore:
    """Replay-safe digest-only webhook/event ID cache with optional persistence."""

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        ttl_s: float = DEFAULT_TTL_S,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        lock_timeout_s: float = DEFAULT_LOCK_TIMEOUT_S,
        clock: Any = None,
    ) -> None:
        if (
            isinstance(ttl_s, bool)
            or not isinstance(ttl_s, (int, float))
            or not math.isfinite(ttl_s)
            or ttl_s <= 0
        ):
            raise RelayError(400, "INVALID_WEBHOOK_DEDUPE_TTL")
        if type(max_entries) is not int or max_entries <= 0:
            raise RelayError(400, "INVALID_WEBHOOK_DEDUPE_MAX_ENTRIES")
        if (
            isinstance(lock_timeout_s, bool)
            or not isinstance(lock_timeout_s, (int, float))
            or not math.isfinite(lock_timeout_s)
            or lock_timeout_s < 0
        ):
            raise RelayError(400, "INVALID_LOCK_TIMEOUT")

        self._path = Path(path) if path is not None else None
        self._ttl_s = float(ttl_s)
        self._max_entries = max_entries
        self._lock_timeout_s = float(lock_timeout_s)
        self._clock = clock if clock is not None else time.time
        self._thread_lock = threading.Lock()
        self._entries: dict[str, float] = {}

        if self._path is not None and self._path.exists():
            with self._lock_context():
                self._entries = self._load_unlocked(now=float(self._clock()))
        elif self._path is not None and self._path.is_symlink():
            raise RelayError(403, "SYMLINK_REFUSED")

    @property
    def path(self) -> Path | None:
        return self._path

    def _lock_context(self):
        assert self._path is not None
        lock_path = self._path.with_name(f"{self._path.name}.lock")
        return advisory_file_lock(lock_path, mode=0o600, timeout_s=self._lock_timeout_s)

    def _prune_unlocked(self, entries: dict[str, float], now: float) -> dict[str, float]:
        cutoff = now - self._ttl_s
        kept = {digest: ts for digest, ts in entries.items() if ts > cutoff}
        if len(kept) > self._max_entries:
            # Evict oldest entries first, deterministic tie-break on digest.
            ordered = sorted(kept.items(), key=lambda item: (item[1], item[0]))
            kept = dict(ordered[-self._max_entries:])
        return kept

    def _load_unlocked(self, *, now: float) -> dict[str, float]:
        assert self._path is not None
        if self._path.is_symlink():
            raise RelayError(403, "SYMLINK_REFUSED")
        if not self._path.exists():
            return {}
        raw = _read_regular_private_bytes(self._path)
        try:
            doc = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_nonfinite_constant,
            )
        except RelayError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RelayError(400, "WEBHOOK_DEDUPE_CORRUPT") from exc
        if not isinstance(doc, dict) or doc.get("schema") != DEDUPE_SCHEMA:
            raise RelayError(400, "WEBHOOK_DEDUPE_SCHEMA_INVALID")
        raw_entries = doc.get("entries")
        if not isinstance(raw_entries, dict):
            raise RelayError(400, "WEBHOOK_DEDUPE_SCHEMA_INVALID")
        parsed: dict[str, float] = {}
        for digest, ts in raw_entries.items():
            if not _is_sha256_hex(digest):
                raise RelayError(400, "WEBHOOK_DEDUPE_DIGEST_INVALID")
            if (
                isinstance(ts, bool)
                or not isinstance(ts, (int, float))
                or not math.isfinite(ts)
            ):
                raise RelayError(400, "WEBHOOK_DEDUPE_TIMESTAMP_INVALID")
            parsed[digest] = float(ts)
        return self._prune_unlocked(parsed, now)

    def _save_unlocked(self, entries: dict[str, float], *, now: float) -> None:
        assert self._path is not None
        payload = {
            "schema": DEDUPE_SCHEMA,
            "updated_at": round(now, 6),
            "ttl_s": self._ttl_s,
            "max_entries": self._max_entries,
            "entries": dict(sorted(entries.items())),
        }
        data = (json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
        atomic_write_bytes(self._path, data, mode=0o600, refuse_symlink=True, fsync_dir_after=True)

    def check_and_record(self, event_id: str) -> bool:
        """Return ``True`` if ``event_id`` was already seen within TTL; else record it."""
        digest = hash_event_id(event_id)
        now = float(self._clock())
        with self._thread_lock:
            if self._path is None:
                self._entries = self._prune_unlocked(self._entries, now)
                if digest in self._entries:
                    return True
                self._entries[digest] = now
                if len(self._entries) > self._max_entries:
                    self._entries = self._prune_unlocked(self._entries, now)
                return False

            with self._lock_context():
                entries = self._load_unlocked(now=now)
                if digest in entries:
                    self._entries = entries
                    return True
                entries[digest] = now
                entries = self._prune_unlocked(entries, now)
                self._save_unlocked(entries, now=now)
                self._entries = entries
                return False

    def __call__(self, event_id: str) -> bool:
        """Callable alias so an instance plugs directly into ``dedupe_check=``."""
        return self.check_and_record(event_id)

    def prune_expired(self) -> int:
        """Prune expired entries and return the number removed."""
        now = float(self._clock())
        with self._thread_lock:
            if self._path is None:
                before = len(self._entries)
                self._entries = self._prune_unlocked(self._entries, now)
                return before - len(self._entries)
            with self._lock_context():
                entries = self._load_unlocked(now=now)
                before = len(entries)
                pruned = self._prune_unlocked(entries, now)
                if len(pruned) != before:
                    self._save_unlocked(pruned, now=now)
                self._entries = pruned
                return before - len(pruned)

    def summary(self) -> dict[str, Any]:
        """Return non-sensitive metadata (no digests or raw IDs)."""
        now = float(self._clock())
        with self._thread_lock:
            if self._path is not None:
                with self._lock_context():
                    entries = self._load_unlocked(now=now)
                    self._entries = entries
            else:
                self._entries = self._prune_unlocked(self._entries, now)
                entries = self._entries
            return {
                "schema": DEDUPE_SCHEMA,
                "entry_count": len(entries),
                "ttl_s": self._ttl_s,
                "max_entries": self._max_entries,
                "persisted": self._path is not None,
            }
