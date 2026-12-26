"""Durable receiver correlation & duplicate-count ledger (zero external deps).

Closes the durable receiver-side correlation contract identified in
``BO#470#issuecomment-8087238506`` and ``#207#issuecomment-8087236493``, plus
the TR ``#442`` hardening fixes (``#207#issuecomment-8088365557`` /
``BO#470#issuecomment-8088365777``):

- Explicit lifecycle stages (distinct from sender HTTP ``200`` delivery):
  ``RECEIVED -> ACK -> START -> TERMINAL -> REPLY``.
- Tracks exact integer ``duplicate_count`` per correlated ``event_id`` across
  replays and restarts without resetting stage or triggering re-execution.
- Persists ONLY ``SHA-256(event_id)`` hex digests (schema
  ``crewstew-receiver-correlation-v1``); raw ``event_id`` strings and payload
  bodies are never written to disk.
- Capacity eviction only drops completed (``TERMINAL`` / ``REPLY``) records,
  oldest first; if capacity cannot be satisfied without evicting an unresolved
  record, mutations and reloads fail closed with ``CORRELATION_CAPACITY_EXHAUSTED``.
- Enforces monotonic stage timestamps (``stage_ts >= prior_stage_ts``) and
  complete prerequisite stage history both during live transitions and on reload.
- Classifies pre-dispatch rollback vs. post-dispatch recovery so callers never
  confuse a sender HTTP ``200`` with receiver execution.
- POSIX symlink-safe advisory locking (``advisory_file_lock``), ``0600`` atomic
  writes (``atomic_write_bytes``), strict RFC 8259 JSON (``allow_nan=False``),
  and fail-closed validation on load.
"""
from __future__ import annotations

import json
import math
import os
import stat
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from posix_open_safe import advisory_file_lock, atomic_write_bytes
from relay_common import RelayError
from webhook_dedupe import hash_event_id

CORRELATION_SCHEMA = "crewstew-receiver-correlation-v1"
DEFAULT_MAX_RECORDS = 4096
DEFAULT_LOCK_TIMEOUT_S = 5.0

STAGE_RECEIVED = "RECEIVED"
STAGE_ACK = "ACK"
STAGE_START = "START"
STAGE_TERMINAL = "TERMINAL"
STAGE_REPLY = "REPLY"

ORDERED_STAGES: tuple[str, ...] = (
    STAGE_RECEIVED,
    STAGE_ACK,
    STAGE_START,
    STAGE_TERMINAL,
    STAGE_REPLY,
)

STAGE_ORDER: dict[str, int] = {
    STAGE_RECEIVED: 1,
    STAGE_ACK: 2,
    STAGE_START: 3,
    STAGE_TERMINAL: 4,
    STAGE_REPLY: 5,
}

TERMINAL_STATUSES = frozenset({"COMPLETED", "FAILED", "ABORTED"})

RECOVERY_PRE_DISPATCH_ROLLBACK = "PRE_DISPATCH_ROLLBACK"
RECOVERY_POST_DISPATCH_PENDING = "POST_DISPATCH_PENDING"
RECOVERY_POST_DISPATCH_IN_FLIGHT = "POST_DISPATCH_IN_FLIGHT"
RECOVERY_POST_DISPATCH_TERMINAL = "POST_DISPATCH_TERMINAL"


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
            raise RelayError(400, "CORRELATION_DUPLICATE_KEY")
        out[k] = v
    return out


def _reject_nonfinite_constant(_token: str) -> Any:
    raise RelayError(400, "CORRELATION_NONFINITE_NUMBER")


def _validate_finite_timestamp(value: Any, code: str = "CORRELATION_TIMESTAMP_INVALID") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise RelayError(400, code)
    return float(value)


def _validate_nonneg_int(value: Any, code: str) -> int:
    if type(value) is not int or value < 0:
        raise RelayError(400, code)
    return value


def _read_regular_private_bytes(path: Path) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if getattr(exc, "errno", None) == 40:  # ELOOP
            raise RelayError(403, "SYMLINK_REFUSED") from exc
        raise RelayError(403, "CORRELATION_OPEN_FAILED") from exc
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


@dataclass(frozen=True)
class CorrelationReceipt:
    """Redacted correlation status returned without exposing raw ``event_id``."""

    event_digest: str
    stage: str
    duplicate: bool
    duplicate_count: int
    terminal_status: str | None
    updated_at: float


class ReceiverCorrelationStore:
    """Durable, digest-only receiver lifecycle & duplicate-count tracker."""

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        max_records: int = DEFAULT_MAX_RECORDS,
        lock_timeout_s: float = DEFAULT_LOCK_TIMEOUT_S,
        clock: Any = None,
    ) -> None:
        if type(max_records) is not int or max_records <= 0:
            raise RelayError(400, "INVALID_CORRELATION_MAX_RECORDS")
        if (
            isinstance(lock_timeout_s, bool)
            or not isinstance(lock_timeout_s, (int, float))
            or not math.isfinite(lock_timeout_s)
            or lock_timeout_s < 0
        ):
            raise RelayError(400, "INVALID_LOCK_TIMEOUT")

        self._path = Path(path) if path is not None else None
        self._max_records = max_records
        self._lock_timeout_s = float(lock_timeout_s)
        self._clock = clock if clock is not None else time.time
        self._thread_lock = threading.Lock()
        self._records: dict[str, dict[str, Any]] = {}

        if self._path is not None and self._path.exists():
            with self._lock_context():
                self._records = self._load_unlocked()
        elif self._path is not None and self._path.is_symlink():
            raise RelayError(403, "SYMLINK_REFUSED")

    @property
    def path(self) -> Path | None:
        return self._path

    def _lock_context(self):
        assert self._path is not None
        lock_path = self._path.with_name(f"{self._path.name}.lock")
        return advisory_file_lock(lock_path, mode=0o600, timeout_s=self._lock_timeout_s)

    def _prune_unlocked(self, records: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        if len(records) <= self._max_records:
            return records
        need_to_evict = len(records) - self._max_records
        evictable = [
            (digest, rec)
            for digest, rec in records.items()
            if STAGE_ORDER[rec["stage"]] >= STAGE_ORDER[STAGE_TERMINAL]
        ]
        if len(evictable) < need_to_evict:
            raise RelayError(507, "CORRELATION_CAPACITY_EXHAUSTED")
        evictable.sort(key=lambda item: (item[1]["updated_at"], item[0]))
        evict_keys = {digest for digest, _ in evictable[:need_to_evict]}
        return {digest: rec for digest, rec in records.items() if digest not in evict_keys}

    def _validate_record(self, digest: str, rec: Any) -> dict[str, Any]:
        if not _is_sha256_hex(digest):
            raise RelayError(400, "CORRELATION_DIGEST_INVALID")
        if not isinstance(rec, dict):
            raise RelayError(400, "CORRELATION_RECORD_INVALID")
        stage = rec.get("stage")
        if stage not in STAGE_ORDER:
            raise RelayError(400, "CORRELATION_STAGE_INVALID")
        dup_count = _validate_nonneg_int(rec.get("duplicate_count"), "CORRELATION_DUPLICATE_COUNT_INVALID")
        created_at = _validate_finite_timestamp(rec.get("created_at"))
        updated_at = _validate_finite_timestamp(rec.get("updated_at"))
        if updated_at < created_at:
            raise RelayError(400, "CORRELATION_TIMESTAMP_ORDER_INVALID")
        terminal_status = rec.get("terminal_status")
        if terminal_status is not None and terminal_status not in TERMINAL_STATUSES:
            raise RelayError(400, "CORRELATION_TERMINAL_STATUS_INVALID")
        if STAGE_ORDER[stage] >= STAGE_ORDER[STAGE_TERMINAL] and terminal_status is None:
            raise RelayError(400, "CORRELATION_TERMINAL_STATUS_REQUIRED")
        if STAGE_ORDER[stage] < STAGE_ORDER[STAGE_TERMINAL] and terminal_status is not None:
            raise RelayError(400, "CORRELATION_TERMINAL_STATUS_UNEXPECTED")
        stage_times = rec.get("stage_times")
        if not isinstance(stage_times, dict):
            raise RelayError(400, "CORRELATION_STAGE_TIMES_INVALID")
        validated_times: dict[str, float] = {}
        for k, v in stage_times.items():
            if k not in STAGE_ORDER:
                raise RelayError(400, "CORRELATION_STAGE_INVALID")
            validated_times[k] = _validate_finite_timestamp(v)

        expected_stages = ORDERED_STAGES[:STAGE_ORDER[stage]]
        expected_set = set(expected_stages)
        if any(s not in validated_times for s in expected_stages):
            raise RelayError(400, "CORRELATION_STAGE_HISTORY_INCOMPLETE")
        if any(s not in expected_set for s in validated_times):
            raise RelayError(400, "CORRELATION_STAGE_HISTORY_INVALID")

        prior_ts: float | None = None
        for s in expected_stages:
            ts = validated_times[s]
            if prior_ts is not None and ts < prior_ts:
                raise RelayError(400, "CORRELATION_STAGE_TIMESTAMP_REGRESSION")
            prior_ts = ts

        return {
            "stage": stage,
            "duplicate_count": dup_count,
            "created_at": created_at,
            "updated_at": updated_at,
            "terminal_status": terminal_status,
            "stage_times": validated_times,
        }

    def _load_unlocked(self) -> dict[str, dict[str, Any]]:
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
            raise RelayError(400, "CORRELATION_CORRUPT") from exc
        if not isinstance(doc, dict) or doc.get("schema") != CORRELATION_SCHEMA:
            raise RelayError(400, "CORRELATION_SCHEMA_INVALID")
        raw_records = doc.get("records")
        if not isinstance(raw_records, dict):
            raise RelayError(400, "CORRELATION_SCHEMA_INVALID")
        parsed = {
            digest: self._validate_record(digest, rec)
            for digest, rec in raw_records.items()
        }
        return self._prune_unlocked(parsed)

    def _save_unlocked(self, records: dict[str, dict[str, Any]], *, now: float) -> None:
        assert self._path is not None
        payload = {
            "schema": CORRELATION_SCHEMA,
            "updated_at": round(now, 6),
            "max_records": self._max_records,
            "records": dict(sorted(records.items())),
        }
        data = (
            json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
        ).encode("utf-8")
        atomic_write_bytes(self._path, data, mode=0o600, refuse_symlink=True, fsync_dir_after=True)

    def _now(self) -> float:
        return round(_validate_finite_timestamp(self._clock(), "INVALID_CLOCK"), 6)

    def _receipt(self, digest: str, rec: dict[str, Any], *, duplicate: bool) -> CorrelationReceipt:
        return CorrelationReceipt(
            event_digest=digest,
            stage=rec["stage"],
            duplicate=duplicate,
            duplicate_count=rec["duplicate_count"],
            terminal_status=rec["terminal_status"],
            updated_at=rec["updated_at"],
        )

    def _mutate(self, fn):
        now = self._now()
        with self._thread_lock:
            if self._path is None:
                records = {
                    digest: {**rec, "stage_times": dict(rec["stage_times"])}
                    for digest, rec in self._records.items()
                }
                result = fn(records, now)
                self._records = self._prune_unlocked(records)
                return result
            with self._lock_context():
                records = self._load_unlocked()
                result = fn(records, now)
                records = self._prune_unlocked(records)
                self._save_unlocked(records, now=now)
                self._records = records
                return result

    def record_receipt(self, event_id: str) -> CorrelationReceipt:
        """Record webhook receipt or increment ``duplicate_count`` on replay."""
        digest = hash_event_id(event_id)

        def _op(records: dict[str, dict[str, Any]], now: float) -> CorrelationReceipt:
            existing = records.get(digest)
            if existing is not None:
                existing["duplicate_count"] += 1
                existing["updated_at"] = max(existing["updated_at"], now)
                return self._receipt(digest, existing, duplicate=True)
            rec: dict[str, Any] = {
                "stage": STAGE_RECEIVED,
                "duplicate_count": 0,
                "created_at": now,
                "updated_at": now,
                "terminal_status": None,
                "stage_times": {STAGE_RECEIVED: now},
            }
            records[digest] = rec
            return self._receipt(digest, rec, duplicate=False)

        return self._mutate(_op)

    def advance_stage(
        self,
        event_id: str,
        stage: str,
        *,
        terminal_status: str | None = None,
    ) -> CorrelationReceipt:
        """Advance an existing correlation record strictly forward by one stage."""
        if stage not in STAGE_ORDER or stage == STAGE_RECEIVED:
            raise RelayError(400, "CORRELATION_STAGE_INVALID")
        if stage == STAGE_TERMINAL:
            if terminal_status not in TERMINAL_STATUSES:
                raise RelayError(400, "CORRELATION_TERMINAL_STATUS_REQUIRED")
        elif terminal_status is not None:
            raise RelayError(400, "CORRELATION_TERMINAL_STATUS_UNEXPECTED")

        digest = hash_event_id(event_id)

        def _op(records: dict[str, dict[str, Any]], now: float) -> CorrelationReceipt:
            rec = records.get(digest)
            if rec is None:
                raise RelayError(404, "CORRELATION_EVENT_NOT_FOUND")
            prior_stage = rec["stage"]
            cur_order = STAGE_ORDER[prior_stage]
            new_order = STAGE_ORDER[stage]
            if new_order == cur_order:
                raise RelayError(409, "CORRELATION_STAGE_ALREADY_RECORDED")
            if new_order < cur_order:
                raise RelayError(409, "CORRELATION_STAGE_REGRESSION_REFUSED")
            if new_order != cur_order + 1:
                raise RelayError(409, "CORRELATION_STAGE_SKIP_REFUSED")
            prior_ts = rec["stage_times"][prior_stage]
            if now < prior_ts:
                raise RelayError(409, "CORRELATION_STAGE_TIMESTAMP_REGRESSION")
            rec["stage"] = stage
            rec["stage_times"][stage] = now
            rec["updated_at"] = max(rec["updated_at"], now)
            if stage == STAGE_TERMINAL:
                rec["terminal_status"] = terminal_status
            return self._receipt(digest, rec, duplicate=False)

        return self._mutate(_op)

    def get_receipt(self, event_id: str) -> CorrelationReceipt | None:
        """Read correlation status for ``event_id`` without mutating state."""
        digest = hash_event_id(event_id)
        with self._thread_lock:
            if self._path is not None:
                with self._lock_context():
                    records = self._load_unlocked()
                    self._records = records
            else:
                records = self._records
            rec = records.get(digest)
            if rec is None:
                return None
            return self._receipt(digest, rec, duplicate=False)

    def evaluate_recovery_state(self, event_id: str, *, sender_dispatched: bool) -> dict[str, Any]:
        """Distinguish pre-dispatch rollback from post-dispatch recovery."""
        if type(sender_dispatched) is not bool:
            raise RelayError(400, "INVALID_SENDER_DISPATCHED_FLAG")
        receipt = self.get_receipt(event_id)
        if receipt is None:
            if not sender_dispatched:
                return {
                    "classification": RECOVERY_PRE_DISPATCH_ROLLBACK,
                    "safe_to_rollback": True,
                    "safe_to_blind_retry": False,
                    "stage": None,
                    "duplicate_count": 0,
                }
            return {
                "classification": RECOVERY_POST_DISPATCH_PENDING,
                "safe_to_rollback": False,
                "safe_to_blind_retry": False,
                "stage": None,
                "duplicate_count": 0,
            }
        order = STAGE_ORDER[receipt.stage]
        if order >= STAGE_ORDER[STAGE_TERMINAL]:
            classification = RECOVERY_POST_DISPATCH_TERMINAL
        elif order == STAGE_ORDER[STAGE_START]:
            classification = RECOVERY_POST_DISPATCH_IN_FLIGHT
        else:
            classification = RECOVERY_POST_DISPATCH_PENDING
        return {
            "classification": classification,
            "safe_to_rollback": False,
            "safe_to_blind_retry": False,
            "stage": receipt.stage,
            "terminal_status": receipt.terminal_status,
            "duplicate_count": receipt.duplicate_count,
        }

    def summary(self) -> dict[str, Any]:
        """Return redacted aggregate metrics (no digests or raw event IDs)."""
        with self._thread_lock:
            if self._path is not None:
                with self._lock_context():
                    records = self._load_unlocked()
                    self._records = records
            else:
                records = self._records
            stage_counts = {stage: 0 for stage in STAGE_ORDER}
            total_duplicates = 0
            for rec in records.values():
                stage_counts[rec["stage"]] += 1
                total_duplicates += rec["duplicate_count"]
            return {
                "schema": CORRELATION_SCHEMA,
                "record_count": len(records),
                "total_duplicates": total_duplicates,
                "stage_counts": stage_counts,
                "persisted": self._path is not None,
            }
