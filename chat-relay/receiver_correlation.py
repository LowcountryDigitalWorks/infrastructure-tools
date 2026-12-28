"""Durable receiver correlation & duplicate-count ledger (zero external deps).

Closes the durable receiver-side correlation contract identified in
``BO#470#issuecomment-8087238506`` and ``#207#issuecomment-8087236493``, the TR
``#442`` hardening fixes (``#207#issuecomment-8088365557`` /
``BO#470#issuecomment-8088365777``), and the TR ``#444`` retention/envelope
fixes (``#207#issuecomment-8089169462``):

- Explicit lifecycle stages (distinct from sender HTTP ``200`` delivery):
  ``RECEIVED -> ACK -> START -> TERMINAL -> REPLY``.
- Tracks exact integer ``duplicate_count`` per correlated ``event_id`` across
  replays and restarts without resetting stage or triggering re-execution.
- Persists ONLY ``SHA-256(event_id)`` hex digests (schema
  ``crewstew-receiver-correlation-v1``); raw ``event_id`` strings and payload
  bodies are never written to disk.
- Capacity eviction ONLY drops fully completed ``REPLY`` records, oldest
  first; ``TERMINAL`` records awaiting ``REPLY`` are protected alongside
  earlier unresolved stages. If capacity cannot be satisfied without evicting
  a non-``REPLY`` record, mutations and reloads fail closed atomically with
  HTTP ``507`` (``CORRELATION_CAPACITY_EXHAUSTED``).
- Evicted ``REPLY`` records transition into bounded, durable, digest-only
  tombstones carrying an explicit replay horizon (``evicted_at`` /
  ``replay_until`` / ``terminal_status``) and the recorded ``duplicate_count``
  (legacy tombstones missing that field load as ``None`` so unavailable is
  never conflated with measured ``0``). Replays and recovery lookups for
  tombstoned digests fail closed rather than silently disappearing or
  resetting to ``POST_DISPATCH_PENDING``.
- Tombstone capacity pruning only drops expired tombstones and fails closed
  with ``507`` (``CORRELATION_TOMBSTONE_CAPACITY_EXHAUSTED``) when full of
  active ones. Whenever expired tombstones are pruned, the store records a
  durable monotonic ``history_pruned_through`` watermark,
  ``pruned_tombstone_count``, and pruned duplicate totals. Once history has
  been pruned, absent digests fail closed as ``HISTORY_EXHAUSTED_HOLD``
  (``safe_to_rollback=False``, ``duplicate_count=None``) and
  ``record_receipt`` refuses absent digests with ``409``
  (``CORRELATION_HISTORY_EXHAUSTED``) unless the caller supplies explicit
  ``known_new=True`` (a caller assertion, NOT self-proving: live receiver
  integration must derive it from authenticated durable admission authority,
  never unchecked external input; old-format previously-pruned histories
  cannot prove newness, and ``known_new=True`` still never bypasses retained
  records or tombstones).
- Enforces monotonic stage timestamps (``stage_ts >= prior_stage_ts``),
  complete prerequisite stage history, and timestamp-envelope binding
  (``created_at == RECEIVED`` and ``updated_at >= latest stage``) both during
  live transitions and on reload.
- Classifies pre-dispatch rollback vs. post-dispatch recovery (including
  tombstoned/horizon-expired holds) so callers never confuse a sender HTTP
  ``200`` with receiver execution.
- POSIX symlink-safe advisory locking (``advisory_file_lock``), ``0600`` atomic
  writes (``atomic_write_bytes``), strict RFC 8259 JSON (``allow_nan=False``),
  and fail-closed validation on load.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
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
DEFAULT_MAX_TOMBSTONES = 8192
DEFAULT_TOMBSTONE_TTL_S = 86400.0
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

TERMINAL_STATUSES = frozenset({"COMPLETED", "FAILED", "ABORTED", "UNCERTAIN"})

RECOVERY_PRE_DISPATCH_ROLLBACK = "PRE_DISPATCH_ROLLBACK"
RECOVERY_POST_DISPATCH_PENDING = "POST_DISPATCH_PENDING"
RECOVERY_POST_DISPATCH_IN_FLIGHT = "POST_DISPATCH_IN_FLIGHT"
RECOVERY_POST_DISPATCH_TERMINAL = "POST_DISPATCH_TERMINAL"
RECOVERY_POST_DISPATCH_UNCERTAIN = "POST_DISPATCH_UNCERTAIN"
_AUTHORITY_ID_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,64}$")


def compute_reconciliation_mac(
    secret: bytes,
    *,
    ledger_id: str,
    event_digest: str,
    resolved_status: str,
    authority_id: str,
    reply_delivered: bool,
) -> str:
    """Compute HMAC-SHA256 binding authenticated reconciliation evidence."""
    if not isinstance(secret, (bytes, bytearray)) or len(secret) < 1:
        raise RelayError(400, "CORRELATION_RECONCILIATION_SECRET_INVALID")
    if type(reply_delivered) is not bool:
        raise RelayError(400, "CORRELATION_RECONCILIATION_INVALID")
    payload = json.dumps(
        {
            "purpose": "crewstew-reconcile-uncertain-v1",
            "ledger_id": ledger_id,
            "event_digest": event_digest,
            "resolved_status": resolved_status,
            "authority_id": authority_id,
            "reply_delivered": reply_delivered,
        },
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hmac.new(bytes(secret), payload, hashlib.sha256).hexdigest()
RECOVERY_TOMBSTONED_HOLD = "TOMBSTONED_HOLD"
RECOVERY_HORIZON_EXPIRED_HOLD = "HORIZON_EXPIRED_HOLD"
RECOVERY_HISTORY_EXHAUSTED_HOLD = "HISTORY_EXHAUSTED_HOLD"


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
    reconciliation_key_scope: str | None = None
    reconciliation_verified: bool | None = None
    reconciliation_unverified_legacy: bool = False


class ReceiverCorrelationStore:
    """Durable, digest-only receiver lifecycle & duplicate-count tracker."""

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        max_records: int = DEFAULT_MAX_RECORDS,
        max_tombstones: int = DEFAULT_MAX_TOMBSTONES,
        tombstone_ttl_s: float = DEFAULT_TOMBSTONE_TTL_S,
        lock_timeout_s: float = DEFAULT_LOCK_TIMEOUT_S,
        clock: Any = None,
        ledger_id: str | None = None,
    ) -> None:
        if type(max_records) is not int or max_records <= 0:
            raise RelayError(400, "INVALID_CORRELATION_MAX_RECORDS")
        if type(max_tombstones) is not int or max_tombstones <= 0:
            raise RelayError(400, "INVALID_CORRELATION_MAX_TOMBSTONES")
        if (
            isinstance(tombstone_ttl_s, bool)
            or not isinstance(tombstone_ttl_s, (int, float))
            or not math.isfinite(tombstone_ttl_s)
            or tombstone_ttl_s <= 0
        ):
            raise RelayError(400, "INVALID_CORRELATION_TOMBSTONE_TTL")
        if (
            isinstance(lock_timeout_s, bool)
            or not isinstance(lock_timeout_s, (int, float))
            or not math.isfinite(lock_timeout_s)
            or lock_timeout_s < 0
        ):
            raise RelayError(400, "INVALID_LOCK_TIMEOUT")

        self._path = Path(path) if path is not None else None
        self._max_records = max_records
        self._max_tombstones = max_tombstones
        self._tombstone_ttl_s = float(tombstone_ttl_s)
        self._lock_timeout_s = float(lock_timeout_s)
        self._clock = clock if clock is not None else time.time
        self._thread_lock = threading.Lock()
        self._records: dict[str, dict[str, Any]] = {}
        self._tombstones: dict[str, dict[str, Any]] = {}
        self._history_pruned_through: float | None = None
        self._pruned_tombstone_count = 0
        self._pruned_duplicate_total = 0
        self._pruned_duplicate_count_unknown = 0
        if ledger_id is not None:
            if not _is_sha256_hex(ledger_id):
                raise RelayError(400, "CORRELATION_LEDGER_ID_INVALID")
            self._ledger_id = ledger_id
        else:
            self._ledger_id = secrets.token_hex(32)
        self._ledger_id_loaded = False

        if self._path is not None and self._path.exists():
            with self._lock_context():
                (
                    self._records,
                    self._tombstones,
                    self._history_pruned_through,
                    self._pruned_tombstone_count,
                    self._pruned_duplicate_total,
                    self._pruned_duplicate_count_unknown,
                ) = self._load_unlocked(now=self._now())
        elif self._path is not None and self._path.is_symlink():
            raise RelayError(403, "SYMLINK_REFUSED")

    @property
    def path(self) -> Path | None:
        return self._path

    @property
    def ledger_id(self) -> str:
        return self._ledger_id

    def ensure_persisted(self) -> str:
        """Persist the initialized ledger generation atomically before first mutation.

        Once a store has been initialized/persisted, an absent file fails closed
        with ``503 CORRELATION_STORE_MISSING`` instead of silently recreating an
        empty ledger.
        """
        if self._path is None:
            return self._ledger_id
        with self._thread_lock:
            with self._lock_context():
                if self._path.is_symlink():
                    raise RelayError(403, "SYMLINK_REFUSED")
                if self._path.exists():
                    (
                        self._records,
                        self._tombstones,
                        self._history_pruned_through,
                        self._pruned_tombstone_count,
                        self._pruned_duplicate_total,
                        self._pruned_duplicate_count_unknown,
                    ) = self._load_unlocked(now=self._now())
                elif self._ledger_id_loaded:
                    raise RelayError(503, "CORRELATION_STORE_MISSING")
                else:
                    self._save_unlocked(
                        self._records,
                        self._tombstones,
                        now=self._now(),
                        history_pruned_through=self._history_pruned_through,
                        pruned_tombstone_count=self._pruned_tombstone_count,
                        pruned_duplicate_total=self._pruned_duplicate_total,
                        pruned_duplicate_count_unknown=self._pruned_duplicate_count_unknown,
                    )
                    self._ledger_id_loaded = True
                return self._ledger_id

    def verify_integrity(self) -> str:
        """Reload and validate persisted correlation store integrity and ledger ID."""
        if self._path is None:
            return self._ledger_id
        with self._thread_lock:
            with self._lock_context():
                if self._path.is_symlink():
                    raise RelayError(403, "SYMLINK_REFUSED")
                if not self._path.exists():
                    raise RelayError(503, "CORRELATION_STORE_MISSING")
                self._load_unlocked(now=0.0, prune=False)
                return self._ledger_id

    def _lock_context(self):
        assert self._path is not None
        lock_path = self._path.with_name(f"{self._path.name}.lock")
        return advisory_file_lock(lock_path, mode=0o600, timeout_s=self._lock_timeout_s)

    def _prune_unlocked(
        self,
        records: dict[str, dict[str, Any]],
        tombstones: dict[str, dict[str, Any]],
        *,
        now: float,
        history_pruned_through: float | None = None,
        pruned_tombstone_count: int = 0,
        pruned_duplicate_total: int = 0,
        pruned_duplicate_count_unknown: int = 0,
    ) -> tuple[
        dict[str, dict[str, Any]],
        dict[str, dict[str, Any]],
        float | None,
        int,
        int,
        int,
    ]:
        next_records = records
        next_tombstones = dict(tombstones)
        next_pruned_through = history_pruned_through
        next_pruned_count = pruned_tombstone_count
        next_pruned_dups = pruned_duplicate_total
        next_pruned_unknown = pruned_duplicate_count_unknown

        if len(records) > self._max_records:
            need_to_evict = len(records) - self._max_records
            # Only fully completed REPLY records may be evicted; TERMINAL
            # awaiting REPLY must remain protected alongside earlier stages.
            evictable = [
                (digest, rec)
                for digest, rec in records.items()
                if rec["stage"] == STAGE_REPLY
            ]
            if len(evictable) < need_to_evict:
                raise RelayError(507, "CORRELATION_CAPACITY_EXHAUSTED")
            evictable.sort(key=lambda item: (item[1]["updated_at"], item[0]))
            to_evict = evictable[:need_to_evict]
            evict_keys = {digest for digest, _ in to_evict}
            replay_until = round(now + self._tombstone_ttl_s, 6)
            for digest, rec in to_evict:
                tomb_entry: dict[str, Any] = {
                    "evicted_at": now,
                    "replay_until": replay_until,
                    "terminal_status": rec["terminal_status"],
                    "duplicate_count": rec["duplicate_count"],
                }
                if "reconciled_at" in rec or "reconciled_by" in rec:
                    rec_verified = bool(rec.get("reconciliation_verified", False))
                    rec_scope = rec.get("reconciliation_key_scope", "LEGACY_UNKNOWN")
                    tomb_entry["reconciliation_key_scope"] = rec_scope
                    tomb_entry["reconciliation_verified"] = rec_verified
                    if not rec_verified:
                        tomb_entry["reconciliation_unverified_legacy"] = True
                next_tombstones[digest] = tomb_entry
            next_records = {
                digest: rec for digest, rec in records.items() if digest not in evict_keys
            }

        if len(next_tombstones) > self._max_tombstones:
            need_tomb_evict = len(next_tombstones) - self._max_tombstones
            expired = [
                (digest, tomb)
                for digest, tomb in next_tombstones.items()
                if tomb["replay_until"] <= now
            ]
            if len(expired) < need_tomb_evict:
                raise RelayError(507, "CORRELATION_TOMBSTONE_CAPACITY_EXHAUSTED")
            expired.sort(key=lambda item: (item[1]["replay_until"], item[0]))
            dropped = expired[:need_tomb_evict]
            expired_keys = {digest for digest, _ in dropped}
            max_dropped_until = max(tomb["replay_until"] for _, tomb in dropped)
            if next_pruned_through is None or max_dropped_until > next_pruned_through:
                next_pruned_through = max_dropped_until
            next_pruned_count += len(dropped)
            for _, tomb in dropped:
                dc = tomb["duplicate_count"]
                if dc is None:
                    next_pruned_unknown += 1
                else:
                    next_pruned_dups += dc
            next_tombstones = {
                digest: tomb
                for digest, tomb in next_tombstones.items()
                if digest not in expired_keys
            }

        return (
            next_records,
            next_tombstones,
            next_pruned_through,
            next_pruned_count,
            next_pruned_dups,
            next_pruned_unknown,
        )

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
        if stage == STAGE_REPLY and terminal_status == "UNCERTAIN":
            raise RelayError(400, "CORRELATION_UNCERTAIN_REPLY_REFUSED")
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

        if created_at != validated_times[STAGE_RECEIVED]:
            raise RelayError(400, "CORRELATION_CREATED_AT_MISMATCH")
        if updated_at < validated_times[stage]:
            raise RelayError(400, "CORRELATION_UPDATED_AT_REGRESSION")

        reconciled_at_raw = rec.get("reconciled_at")
        reconciled_by_raw = rec.get("reconciled_by")
        has_rec_at = reconciled_at_raw is not None
        has_rec_by = reconciled_by_raw is not None
        if has_rec_at != has_rec_by:
            raise RelayError(400, "CORRELATION_RECONCILIATION_INVALID")
        out: dict[str, Any] = {
            "stage": stage,
            "duplicate_count": dup_count,
            "created_at": created_at,
            "updated_at": updated_at,
            "terminal_status": terminal_status,
            "stage_times": validated_times,
        }
        if has_rec_at and has_rec_by:
            reconciled_at = _validate_finite_timestamp(reconciled_at_raw, "CORRELATION_RECONCILIATION_INVALID")
            if (
                stage not in (STAGE_TERMINAL, STAGE_REPLY)
                or terminal_status == "UNCERTAIN"
                or reconciled_at < validated_times[STAGE_TERMINAL]
                or reconciled_at > updated_at
            ):
                raise RelayError(400, "CORRELATION_RECONCILIATION_INVALID")
            if stage == STAGE_REPLY and validated_times[STAGE_REPLY] < reconciled_at:
                raise RelayError(400, "CORRELATION_RECONCILIATION_INVALID")
            if type(reconciled_by_raw) is not str:
                raise RelayError(400, "CORRELATION_RECONCILIATION_INVALID")
            clean_reconciled_by = reconciled_by_raw.strip()
            if not _AUTHORITY_ID_RE.match(clean_reconciled_by):
                raise RelayError(400, "CORRELATION_RECONCILIATION_INVALID")
            out["reconciled_at"] = reconciled_at
            out["reconciled_by"] = clean_reconciled_by
            has_rec_digest = "reconciliation_digest" in rec and rec.get("reconciliation_digest") is not None
            if has_rec_digest:
                rec_digest = rec.get("reconciliation_digest")
                if not _is_sha256_hex(rec_digest):
                    raise RelayError(400, "CORRELATION_RECONCILIATION_INVALID")
                out["reconciliation_digest"] = rec_digest
            has_key_scope = "reconciliation_key_scope" in rec and rec.get("reconciliation_key_scope") is not None
            if has_key_scope:
                key_scope = rec.get("reconciliation_key_scope")
                if type(key_scope) is not str or key_scope not in (
                    "SEPARATE_SECRET",
                    "DELIVERY_SECRET_FALLBACK",
                    "LEGACY_UNKNOWN",
                ):
                    raise RelayError(400, "CORRELATION_RECONCILIATION_INVALID")
            else:
                # Legacy records lacking reconciliation_key_scope default to LEGACY_UNKNOWN
                # and must NOT be labeled verified even when a digest is present.
                key_scope = "LEGACY_UNKNOWN"
            verified_flag = bool(has_rec_digest and key_scope == "SEPARATE_SECRET")
            if "reconciliation_verified" in rec:
                raw_verified = rec.get("reconciliation_verified")
                if type(raw_verified) is not bool:
                    raise RelayError(400, "CORRELATION_RECONCILIATION_INVALID")
                # Migrate historical #464 records (digest present, reconciliation_verified=True,
                # missing reconciliation_key_scope) on load without discarding evidence.
                is_legacy_464 = (
                    not has_key_scope
                    and has_rec_digest
                    and raw_verified is True
                )
                if not is_legacy_464 and raw_verified != verified_flag:
                    raise RelayError(400, "CORRELATION_RECONCILIATION_INVALID")
            out["reconciliation_key_scope"] = key_scope
            out["reconciliation_verified"] = verified_flag
        return out

    def _validate_tombstone(self, digest: str, tomb: Any) -> dict[str, Any]:
        if not _is_sha256_hex(digest):
            raise RelayError(400, "CORRELATION_DIGEST_INVALID")
        if not isinstance(tomb, dict):
            raise RelayError(400, "CORRELATION_TOMBSTONE_INVALID")
        evicted_at = _validate_finite_timestamp(tomb.get("evicted_at"))
        replay_until = _validate_finite_timestamp(tomb.get("replay_until"))
        if replay_until < evicted_at:
            raise RelayError(400, "CORRELATION_TOMBSTONE_HORIZON_INVALID")
        terminal_status = tomb.get("terminal_status")
        if terminal_status not in TERMINAL_STATUSES:
            raise RelayError(400, "CORRELATION_TERMINAL_STATUS_INVALID")
        raw_dup_count = tomb.get("duplicate_count", None)
        if raw_dup_count is None:
            dup_count: int | None = None
        else:
            dup_count = _validate_nonneg_int(raw_dup_count, "CORRELATION_DUPLICATE_COUNT_INVALID")
        out_tomb: dict[str, Any] = {
            "evicted_at": evicted_at,
            "replay_until": replay_until,
            "terminal_status": terminal_status,
            "duplicate_count": dup_count,
        }
        has_tomb_scope = "reconciliation_key_scope" in tomb and tomb.get("reconciliation_key_scope") is not None
        has_tomb_verified = "reconciliation_verified" in tomb and tomb.get("reconciliation_verified") is not None
        has_tomb_unverified = "reconciliation_unverified_legacy" in tomb and tomb.get("reconciliation_unverified_legacy") is not None
        if has_tomb_scope or has_tomb_verified or has_tomb_unverified:
            tomb_scope = tomb.get("reconciliation_key_scope", "LEGACY_UNKNOWN")
            if type(tomb_scope) is not str or tomb_scope not in (
                "SEPARATE_SECRET",
                "DELIVERY_SECRET_FALLBACK",
                "LEGACY_UNKNOWN",
            ):
                raise RelayError(400, "CORRELATION_RECONCILIATION_INVALID")
            tomb_verified = tomb.get("reconciliation_verified", False)
            if type(tomb_verified) is not bool:
                raise RelayError(400, "CORRELATION_RECONCILIATION_INVALID")
            if tomb_verified and tomb_scope != "SEPARATE_SECRET":
                raise RelayError(400, "CORRELATION_RECONCILIATION_INVALID")
            out_tomb["reconciliation_key_scope"] = tomb_scope
            out_tomb["reconciliation_verified"] = tomb_verified
            if has_tomb_unverified:
                raw_unv = tomb.get("reconciliation_unverified_legacy")
                if type(raw_unv) is not bool or raw_unv != (not tomb_verified):
                    raise RelayError(400, "CORRELATION_RECONCILIATION_INVALID")
                if raw_unv:
                    out_tomb["reconciliation_unverified_legacy"] = True
            elif not tomb_verified:
                out_tomb["reconciliation_unverified_legacy"] = True
        return out_tomb

    def _check_tombstone_replay(
        self,
        tombstones: dict[str, dict[str, Any]],
        digest: str,
        now: float,
    ) -> None:
        tomb = tombstones.get(digest)
        if tomb is None:
            return
        if tomb["replay_until"] > now:
            raise RelayError(409, "CORRELATION_REPLAY_TOMBSTONED")
        raise RelayError(409, "CORRELATION_REPLAY_HORIZON_EXPIRED")

    def _load_unlocked(
        self,
        *,
        now: float,
        prune: bool = True,
    ) -> tuple[
        dict[str, dict[str, Any]],
        dict[str, dict[str, Any]],
        float | None,
        int,
        int,
        int,
    ]:
        assert self._path is not None
        if self._path.is_symlink():
            raise RelayError(403, "SYMLINK_REFUSED")
        if not self._path.exists():
            if self._ledger_id_loaded:
                raise RelayError(503, "CORRELATION_STORE_MISSING")
            return {}, {}, None, 0, 0, 0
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
        raw_tombstones = doc.get("tombstones", {})
        if not isinstance(raw_tombstones, dict):
            raise RelayError(400, "CORRELATION_SCHEMA_INVALID")
        raw_pruned_through = doc.get("history_pruned_through", None)
        if raw_pruned_through is None:
            pruned_through: float | None = None
        else:
            pruned_through = _validate_finite_timestamp(
                raw_pruned_through, "CORRELATION_PRUNED_HORIZON_INVALID"
            )
        pruned_count = _validate_nonneg_int(
            doc.get("pruned_tombstone_count", 0), "CORRELATION_PRUNED_COUNT_INVALID"
        )
        pruned_dups = _validate_nonneg_int(
            doc.get("pruned_duplicate_total", 0), "CORRELATION_PRUNED_DUPLICATE_COUNT_INVALID"
        )
        pruned_unknown = _validate_nonneg_int(
            doc.get("pruned_duplicate_count_unknown", 0),
            "CORRELATION_PRUNED_DUPLICATE_COUNT_INVALID",
        )
        if pruned_count > 0 and pruned_through is None:
            raise RelayError(400, "CORRELATION_PRUNED_HORIZON_INVALID")
        if pruned_unknown > pruned_count:
            raise RelayError(400, "CORRELATION_PRUNED_DUPLICATE_COUNT_INVALID")
        parsed_records = {
            digest: self._validate_record(digest, rec)
            for digest, rec in raw_records.items()
        }
        parsed_tombstones = {
            digest: self._validate_tombstone(digest, tomb)
            for digest, tomb in raw_tombstones.items()
        }
        if any(digest in parsed_records for digest in parsed_tombstones):
            raise RelayError(400, "CORRELATION_TOMBSTONE_CONFLICT")
        if "ledger_id" in doc:
            disk_ledger_id = doc["ledger_id"]
            if not _is_sha256_hex(disk_ledger_id):
                raise RelayError(400, "CORRELATION_LEDGER_ID_INVALID")
            if self._ledger_id_loaded and disk_ledger_id != self._ledger_id:
                raise RelayError(409, "CORRELATION_LEDGER_MISMATCH")
            self._ledger_id = disk_ledger_id
            self._ledger_id_loaded = True
        elif self._ledger_id_loaded:
            raise RelayError(409, "CORRELATION_LEDGER_MISMATCH")
        if not prune:
            return (
                parsed_records,
                parsed_tombstones,
                pruned_through,
                pruned_count,
                pruned_dups,
                pruned_unknown,
            )
        return self._prune_unlocked(
            parsed_records,
            parsed_tombstones,
            now=now,
            history_pruned_through=pruned_through,
            pruned_tombstone_count=pruned_count,
            pruned_duplicate_total=pruned_dups,
            pruned_duplicate_count_unknown=pruned_unknown,
        )

    def _save_unlocked(
        self,
        records: dict[str, dict[str, Any]],
        tombstones: dict[str, dict[str, Any]],
        *,
        now: float,
        history_pruned_through: float | None,
        pruned_tombstone_count: int,
        pruned_duplicate_total: int,
        pruned_duplicate_count_unknown: int,
    ) -> None:
        assert self._path is not None
        payload = {
            "schema": CORRELATION_SCHEMA,
            "ledger_id": self._ledger_id,
            "updated_at": round(now, 6),
            "max_records": self._max_records,
            "max_tombstones": self._max_tombstones,
            "tombstone_ttl_s": self._tombstone_ttl_s,
            "history_pruned_through": history_pruned_through,
            "pruned_tombstone_count": pruned_tombstone_count,
            "pruned_duplicate_total": pruned_duplicate_total,
            "pruned_duplicate_count_unknown": pruned_duplicate_count_unknown,
            "records": dict(sorted(records.items())),
            "tombstones": dict(sorted(tombstones.items())),
        }
        data = (
            json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
        ).encode("utf-8")
        atomic_write_bytes(self._path, data, mode=0o600, refuse_symlink=True, fsync_dir_after=True)

    def _now(self) -> float:
        return round(_validate_finite_timestamp(self._clock(), "INVALID_CLOCK"), 6)

    def _receipt(self, digest: str, rec: dict[str, Any], *, duplicate: bool) -> CorrelationReceipt:
        rec_scope: str | None = None
        rec_verified: bool | None = None
        rec_unverified_legacy = False
        if "reconciled_at" in rec or "reconciled_by" in rec:
            rec_verified = bool(rec.get("reconciliation_verified", False))
            rec_scope = rec.get("reconciliation_key_scope", "LEGACY_UNKNOWN")
            rec_unverified_legacy = not rec_verified
        return CorrelationReceipt(
            event_digest=digest,
            stage=rec["stage"],
            duplicate=duplicate,
            duplicate_count=rec["duplicate_count"],
            terminal_status=rec["terminal_status"],
            updated_at=rec["updated_at"],
            reconciliation_key_scope=rec_scope,
            reconciliation_verified=rec_verified,
            reconciliation_unverified_legacy=rec_unverified_legacy,
        )

    def _mutate(self, fn):
        now = self._now()
        with self._thread_lock:
            if self._path is None:
                records = {
                    digest: {**rec, "stage_times": dict(rec["stage_times"])}
                    for digest, rec in self._records.items()
                }
                tombstones = {
                    digest: dict(tomb)
                    for digest, tomb in self._tombstones.items()
                }
                pruned_through = self._history_pruned_through
                pruned_count = self._pruned_tombstone_count
                pruned_dups = self._pruned_duplicate_total
                pruned_unknown = self._pruned_duplicate_count_unknown
                result = fn(records, tombstones, now, pruned_through)
                (
                    records,
                    tombstones,
                    pruned_through,
                    pruned_count,
                    pruned_dups,
                    pruned_unknown,
                ) = self._prune_unlocked(
                    records,
                    tombstones,
                    now=now,
                    history_pruned_through=pruned_through,
                    pruned_tombstone_count=pruned_count,
                    pruned_duplicate_total=pruned_dups,
                    pruned_duplicate_count_unknown=pruned_unknown,
                )
                for _d, _r in records.items():
                    self._validate_record(_d, _r)
                self._records = records
                self._tombstones = tombstones
                self._history_pruned_through = pruned_through
                self._pruned_tombstone_count = pruned_count
                self._pruned_duplicate_total = pruned_dups
                self._pruned_duplicate_count_unknown = pruned_unknown
                return result
            with self._lock_context():
                (
                    records,
                    tombstones,
                    pruned_through,
                    pruned_count,
                    pruned_dups,
                    pruned_unknown,
                ) = self._load_unlocked(now=now)
                result = fn(records, tombstones, now, pruned_through)
                (
                    records,
                    tombstones,
                    pruned_through,
                    pruned_count,
                    pruned_dups,
                    pruned_unknown,
                ) = self._prune_unlocked(
                    records,
                    tombstones,
                    now=now,
                    history_pruned_through=pruned_through,
                    pruned_tombstone_count=pruned_count,
                    pruned_duplicate_total=pruned_dups,
                    pruned_duplicate_count_unknown=pruned_unknown,
                )
                for _d, _r in records.items():
                    self._validate_record(_d, _r)
                self._save_unlocked(
                    records,
                    tombstones,
                    now=now,
                    history_pruned_through=pruned_through,
                    pruned_tombstone_count=pruned_count,
                    pruned_duplicate_total=pruned_dups,
                    pruned_duplicate_count_unknown=pruned_unknown,
                )
                self._ledger_id_loaded = True
                self._records = records
                self._tombstones = tombstones
                self._history_pruned_through = pruned_through
                self._pruned_tombstone_count = pruned_count
                self._pruned_duplicate_total = pruned_dups
                self._pruned_duplicate_count_unknown = pruned_unknown
                return result

    def record_receipt(
        self,
        event_id: str,
        *,
        known_new: bool = False,
    ) -> CorrelationReceipt:
        """Record webhook receipt or increment ``duplicate_count`` on replay.

        Once expired tombstones have been pruned (``history_pruned_through`` is
        not ``None``), an absent ``event_id`` is ambiguous and fails closed with
        ``409 CORRELATION_HISTORY_EXHAUSTED`` unless the caller supplies
        explicit ``known_new=True``. Integration gate: ``known_new=True`` is
        a caller assertion, not itself proof — actual receiver code must derive
        it from authenticated durable admission authority, never unchecked
        external input, and old-format previously-pruned histories cannot prove
        newness. Retained records and tombstones are always checked first
        regardless of ``known_new``.
        """
        if type(known_new) is not bool:
            raise RelayError(400, "INVALID_KNOWN_NEW_FLAG")
        digest = hash_event_id(event_id)

        def _op(
            records: dict[str, dict[str, Any]],
            tombstones: dict[str, dict[str, Any]],
            now: float,
            pruned_through: float | None,
        ) -> CorrelationReceipt:
            self._check_tombstone_replay(tombstones, digest, now)
            existing = records.get(digest)
            if existing is not None:
                existing["duplicate_count"] += 1
                existing["updated_at"] = max(existing["updated_at"], now)
                return self._receipt(digest, existing, duplicate=True)
            if pruned_through is not None and not known_new:
                raise RelayError(409, "CORRELATION_HISTORY_EXHAUSTED")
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

        def _op(
            records: dict[str, dict[str, Any]],
            tombstones: dict[str, dict[str, Any]],
            now: float,
            _pruned_through: float | None,
        ) -> CorrelationReceipt:
            self._check_tombstone_replay(tombstones, digest, now)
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
            if prior_stage == STAGE_TERMINAL and stage == STAGE_REPLY and rec["terminal_status"] == "UNCERTAIN":
                raise RelayError(409, "CORRELATION_UNCERTAIN_REQUIRES_RECONCILIATION")
            prior_ts = rec["stage_times"][prior_stage]
            if stage == STAGE_REPLY and "reconciled_at" in rec:
                prior_ts = max(prior_ts, rec["reconciled_at"])
            if now < prior_ts:
                raise RelayError(409, "CORRELATION_STAGE_TIMESTAMP_REGRESSION")
            rec["stage"] = stage
            rec["stage_times"][stage] = now
            rec["updated_at"] = max(rec["updated_at"], now)
            if stage == STAGE_TERMINAL:
                rec["terminal_status"] = terminal_status
            return self._receipt(digest, rec, duplicate=False)

        return self._mutate(_op)

    def reconcile_uncertain(
        self,
        event_id: str,
        *,
        resolved_status: str,
        authority_id: str,
        reconciliation_secret: bytes,
        evidence_mac: str,
        reply_delivered: bool = False,
        reconciliation_key_scope: str = "SEPARATE_SECRET",
    ) -> CorrelationReceipt:
        """Reconcile a durable ``UNCERTAIN`` terminal record atomically and monotonically.

        Requires HMAC-bound authenticated evidence (``evidence_mac``) over
        ``(ledger_id, event_digest, resolved_status, authority_id, reply_delivered)``.
        Freeform ``authority_id`` labels alone are refused. When
        ``resolved_status == "COMPLETED"`` and ``reply_delivered is True``,
        reconciliation and ``STAGE_REPLY`` commit inside the same transaction so
        ``REPLY`` is never advanced solely on a post-commit caller boolean.
        """
        if type(resolved_status) is not str or resolved_status not in ("COMPLETED", "FAILED", "ABORTED"):
            raise RelayError(400, "CORRELATION_RECONCILIATION_STATUS_INVALID")
        if type(authority_id) is not str or not _AUTHORITY_ID_RE.match(authority_id.strip()):
            raise RelayError(400, "CORRELATION_RECONCILIATION_AUTHORITY_INVALID")
        if type(reply_delivered) is not bool:
            raise RelayError(400, "CORRELATION_RECONCILIATION_INVALID")
        if type(reconciliation_key_scope) is not str or reconciliation_key_scope not in (
            "SEPARATE_SECRET",
            "DELIVERY_SECRET_FALLBACK",
        ):
            raise RelayError(400, "CORRELATION_RECONCILIATION_INVALID")
        if reply_delivered and resolved_status != "COMPLETED":
            raise RelayError(400, "CORRELATION_UNCERTAIN_REPLY_REFUSED")
        if not _is_sha256_hex(evidence_mac):
            raise RelayError(403, "CORRELATION_RECONCILIATION_UNAUTHENTICATED")
        clean_authority = authority_id.strip()
        digest = hash_event_id(event_id)

        def _op(
            records: dict[str, dict[str, Any]],
            tombstones: dict[str, dict[str, Any]],
            now: float,
            _pruned_through: float | None,
        ) -> CorrelationReceipt:
            expected_mac = compute_reconciliation_mac(
                reconciliation_secret,
                ledger_id=self._ledger_id,
                event_digest=digest,
                resolved_status=resolved_status,
                authority_id=clean_authority,
                reply_delivered=reply_delivered,
            )
            if not hmac.compare_digest(evidence_mac, expected_mac):
                raise RelayError(403, "CORRELATION_RECONCILIATION_UNAUTHENTICATED")
            self._check_tombstone_replay(tombstones, digest, now)
            rec = records.get(digest)
            if rec is None:
                raise RelayError(404, "CORRELATION_EVENT_NOT_FOUND")
            if rec["stage"] != STAGE_TERMINAL or rec["terminal_status"] != "UNCERTAIN":
                raise RelayError(409, "CORRELATION_NOT_UNCERTAIN")
            prior_ts = rec["stage_times"][STAGE_TERMINAL]
            if now < prior_ts:
                raise RelayError(409, "CORRELATION_STAGE_TIMESTAMP_REGRESSION")
            rec["terminal_status"] = resolved_status
            rec["reconciled_at"] = now
            rec["reconciled_by"] = clean_authority
            rec["reconciliation_digest"] = hashlib.sha256(evidence_mac.encode("ascii")).hexdigest()
            rec["reconciliation_key_scope"] = reconciliation_key_scope
            rec["reconciliation_verified"] = bool(reconciliation_key_scope == "SEPARATE_SECRET")
            rec["updated_at"] = max(rec["updated_at"], now)
            if resolved_status == "COMPLETED" and reply_delivered:
                rec["stage"] = STAGE_REPLY
                rec["stage_times"][STAGE_REPLY] = now
            return self._receipt(digest, rec, duplicate=False)

        return self._mutate(_op)

    def _read_state_unlocked(
        self,
        *,
        now: float,
    ) -> tuple[
        dict[str, dict[str, Any]],
        dict[str, dict[str, Any]],
        float | None,
        int,
        int,
        int,
    ]:
        if self._path is not None:
            with self._lock_context():
                (
                    records,
                    tombstones,
                    pruned_through,
                    pruned_count,
                    pruned_dups,
                    pruned_unknown,
                ) = self._load_unlocked(now=now)
                self._records = records
                self._tombstones = tombstones
                self._history_pruned_through = pruned_through
                self._pruned_tombstone_count = pruned_count
                self._pruned_duplicate_total = pruned_dups
                self._pruned_duplicate_count_unknown = pruned_unknown
                return (
                    records,
                    tombstones,
                    pruned_through,
                    pruned_count,
                    pruned_dups,
                    pruned_unknown,
                )
        return (
            self._records,
            self._tombstones,
            self._history_pruned_through,
            self._pruned_tombstone_count,
            self._pruned_duplicate_total,
            self._pruned_duplicate_count_unknown,
        )

    def get_receipt(self, event_id: str) -> CorrelationReceipt | None:
        """Read correlation status for ``event_id`` without mutating state."""
        digest = hash_event_id(event_id)
        now = self._now()
        with self._thread_lock:
            records, _, _, _, _, _ = self._read_state_unlocked(now=now)
            rec = records.get(digest)
            if rec is None:
                return None
            return self._receipt(digest, rec, duplicate=False)

    def evaluate_recovery_state(self, event_id: str, *, sender_dispatched: bool) -> dict[str, Any]:
        """Distinguish pre-dispatch rollback from post-dispatch recovery."""
        if type(sender_dispatched) is not bool:
            raise RelayError(400, "INVALID_SENDER_DISPATCHED_FLAG")
        digest = hash_event_id(event_id)
        now = self._now()
        with self._thread_lock:
            (
                records,
                tombstones,
                pruned_through,
                pruned_count,
                _pruned_dups,
                _pruned_unknown,
            ) = self._read_state_unlocked(now=now)
            rec = records.get(digest)
            tomb = tombstones.get(digest)

        if rec is None:
            if tomb is not None:
                expired = tomb["replay_until"] <= now
                tomb_out: dict[str, Any] = {
                    "classification": (
                        RECOVERY_HORIZON_EXPIRED_HOLD if expired else RECOVERY_TOMBSTONED_HOLD
                    ),
                    "safe_to_rollback": False,
                    "safe_to_blind_retry": False,
                    "stage": STAGE_REPLY,
                    "terminal_status": tomb["terminal_status"],
                    "replay_until": tomb["replay_until"],
                    "duplicate_count": tomb["duplicate_count"],
                }
                if "reconciliation_key_scope" in tomb or "reconciliation_verified" in tomb:
                    tomb_verified = bool(tomb.get("reconciliation_verified", False))
                    tomb_scope = tomb.get("reconciliation_key_scope", "LEGACY_UNKNOWN")
                    tomb_out["reconciliation_verified"] = tomb_verified
                    tomb_out["reconciliation_key_scope"] = tomb_scope
                    if not tomb_verified:
                        tomb_out["reconciliation_unverified_legacy"] = True
                return tomb_out
            if pruned_through is not None:
                return {
                    "classification": RECOVERY_HISTORY_EXHAUSTED_HOLD,
                    "safe_to_rollback": False,
                    "safe_to_blind_retry": False,
                    "stage": None,
                    "duplicate_count": None,
                    "history_pruned_through": pruned_through,
                    "pruned_tombstone_count": pruned_count,
                }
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
        order = STAGE_ORDER[rec["stage"]]
        requires_reconciliation = False
        if order == STAGE_ORDER[STAGE_TERMINAL] and rec["terminal_status"] == "UNCERTAIN":
            classification = RECOVERY_POST_DISPATCH_UNCERTAIN
            requires_reconciliation = True
        elif order >= STAGE_ORDER[STAGE_TERMINAL]:
            classification = RECOVERY_POST_DISPATCH_TERMINAL
        elif order == STAGE_ORDER[STAGE_START]:
            classification = RECOVERY_POST_DISPATCH_IN_FLIGHT
        else:
            classification = RECOVERY_POST_DISPATCH_PENDING
        out = {
            "classification": classification,
            "safe_to_rollback": False,
            "safe_to_blind_retry": False,
            "stage": rec["stage"],
            "terminal_status": rec["terminal_status"],
            "duplicate_count": rec["duplicate_count"],
        }
        if requires_reconciliation:
            out["requires_reconciliation"] = True
        if "reconciled_at" in rec or "reconciled_by" in rec:
            rec_verified = bool(rec.get("reconciliation_verified", False))
            rec_scope = rec.get("reconciliation_key_scope", "LEGACY_UNKNOWN")
            out["reconciliation_verified"] = rec_verified
            out["reconciliation_key_scope"] = rec_scope
            if not rec_verified:
                out["reconciliation_unverified_legacy"] = True
        return out

    def summary(self) -> dict[str, Any]:
        """Return redacted aggregate metrics (no digests or raw event IDs)."""
        now = self._now()
        with self._thread_lock:
            (
                records,
                tombstones,
                pruned_through,
                pruned_count,
                pruned_dups,
                pruned_unknown,
            ) = self._read_state_unlocked(now=now)
            stage_counts = {stage: 0 for stage in STAGE_ORDER}
            total_duplicates = 0
            for rec in records.values():
                stage_counts[rec["stage"]] += 1
                total_duplicates += rec["duplicate_count"]
            tombstone_duplicates = 0
            tombstone_dup_unknown = 0
            for tomb in tombstones.values():
                dc = tomb["duplicate_count"]
                if dc is None:
                    tombstone_dup_unknown += 1
                else:
                    tombstone_duplicates += dc
            return {
                "schema": CORRELATION_SCHEMA,
                "ledger_id": self._ledger_id,
                "record_count": len(records),
                "tombstone_count": len(tombstones),
                "max_tombstones": self._max_tombstones,
                "tombstone_ttl_s": self._tombstone_ttl_s,
                "total_duplicates": total_duplicates,
                "tombstone_duplicates": tombstone_duplicates,
                "tombstone_duplicate_count_unknown": tombstone_dup_unknown,
                "history_pruned_through": pruned_through,
                "pruned_tombstone_count": pruned_count,
                "pruned_duplicate_total": pruned_dups,
                "pruned_duplicate_count_unknown": pruned_unknown,
                "stage_counts": stage_counts,
                "persisted": self._path is not None,
            }
