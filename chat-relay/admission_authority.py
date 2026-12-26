"""Authenticated durable admission-authority seam for ``receiver_correlation``.

Zero external dependencies (Python 3.11+ stdlib only).

Closes the TR ``#446`` integration gate (`#207#issuecomment-8104093181`):
- Issues and persists HMAC-SHA256-authenticated, digest-only room/message
  admission records atomically to disk (``0600``, ``O_NOFOLLOW | O_CLOEXEC``,
  ``S_ISREG``, strict RFC 8259 JSON, ``advisory_file_lock``).
- Never logs or persists raw secrets or raw ``event_id`` values.
- Is the ONLY source allowed to derive ``known_new=True`` when invoking
  ``ReceiverCorrelationStore.record_receipt()``.
- Rejects unchecked external ``known_new`` flags.
- Refuses to prove newness from old-format previously-pruned histories (legacy
  ``pruned_duplicate_count_unknown > 0``, mismatched ``lineage_epoch``, or
  proofs issued at/before ``history_pruned_through``).
- Each admission proof can derive ``known_new=True`` at most once
  (``consumed=True`` persisted atomically across restarts).
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import secrets
import stat
import threading
import time
from typing import Any

from posix_open_safe import advisory_file_lock, atomic_write_bytes
from receiver_correlation import (
    RECOVERY_HISTORY_EXHAUSTED_HOLD,
    CorrelationReceipt,
    ReceiverCorrelationStore,
)
from relay_common import (
    RelayError,
    assert_no_secret_markers,
    canonical_json,
    derive_mac_key,
    non_empty_id,
)
from webhook_dedupe import hash_event_id

ADMISSION_SCHEMA = "crewstew-admission-authority-v1"
_ADMISSION_FILE_DOMAIN = b"crewstew-admission-authority-file-v1"
_ADMISSION_PROOF_DOMAIN = b"crewstew-admission-authority-proof-v1"
DEFAULT_ADMISSION_TTL_S = 3600.0
DEFAULT_MAX_ADMISSIONS = 4096
DEFAULT_LOCK_TIMEOUT_S = 5.0

_TOP_LEVEL_KEYS = frozenset(
    {"schema", "lineage_epoch", "updated_at", "max_records", "records", "mac"}
)
_RECORD_KEYS = frozenset(
    {
        "proof_id",
        "room_id",
        "event_digest",
        "lineage_epoch",
        "history_format",
        "issued_at",
        "expires_at",
        "consumed",
        "mac",
    }
)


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
            raise RelayError(400, "ADMISSION_DUPLICATE_KEY")
        out[k] = v
    return out


def _reject_nonfinite_constant(_token: str) -> Any:
    raise RelayError(400, "ADMISSION_NONFINITE_NUMBER")


def _validate_finite_float(value: Any, code: str = "ADMISSION_TIMESTAMP_INVALID") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise RelayError(400, code)
    return float(value)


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
        raise RelayError(403, "ADMISSION_OPEN_FAILED") from exc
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
class AdmissionProof:
    """Authenticated admission proof bound to one room, event digest, and lineage."""

    proof_id: str
    room_id: str
    event_digest: str
    lineage_epoch: str
    issued_at: float
    expires_at: float
    mac: str = field(repr=False)


class AdmissionAuthority:
    """Durable HMAC-authenticated admission-authority seam for ``receiver_correlation``."""

    def __init__(
        self,
        path: str | Path,
        *,
        master_secret: bytes,
        lineage_epoch: str = "v1",
        max_records: int = DEFAULT_MAX_ADMISSIONS,
        default_ttl_s: float = DEFAULT_ADMISSION_TTL_S,
        lock_timeout_s: float = DEFAULT_LOCK_TIMEOUT_S,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if not isinstance(master_secret, (bytes, bytearray)) or len(master_secret) < 16:
            raise RelayError(400, "INVALID_ADMISSION_SECRET")
        if type(max_records) is not int or max_records <= 0:
            raise RelayError(400, "INVALID_ADMISSION_MAX_RECORDS")
        if (
            isinstance(default_ttl_s, bool)
            or not isinstance(default_ttl_s, (int, float))
            or not math.isfinite(default_ttl_s)
            or default_ttl_s <= 0
        ):
            raise RelayError(400, "INVALID_ADMISSION_TTL")
        if (
            isinstance(lock_timeout_s, bool)
            or not isinstance(lock_timeout_s, (int, float))
            or not math.isfinite(lock_timeout_s)
            or lock_timeout_s < 0
        ):
            raise RelayError(400, "INVALID_LOCK_TIMEOUT")

        self._path = Path(path)
        self._lineage_epoch = non_empty_id(lineage_epoch, "INVALID_LINEAGE_EPOCH")
        self._file_key = derive_mac_key(bytes(master_secret), _ADMISSION_FILE_DOMAIN)
        self._proof_key = derive_mac_key(bytes(master_secret), _ADMISSION_PROOF_DOMAIN)
        self._max_records = max_records
        self._default_ttl_s = float(default_ttl_s)
        self._lock_timeout_s = float(lock_timeout_s)
        self._clock: Callable[[], float] = clock or time.time
        self._thread_lock = threading.Lock()

        if self._path.is_symlink():
            raise RelayError(403, "SYMLINK_REFUSED")
        if self._path.exists():
            with self._lock_context():
                self._load_unlocked()

    @property
    def path(self) -> Path:
        return self._path

    @property
    def lineage_epoch(self) -> str:
        return self._lineage_epoch

    def _now(self) -> float:
        return round(_validate_finite_float(self._clock(), "INVALID_CLOCK"), 6)

    def _lock_context(self):
        lock_path = self._path.with_name(f"{self._path.name}.lock")
        return advisory_file_lock(lock_path, mode=0o600, timeout_s=self._lock_timeout_s)

    def _compute_proof_mac(
        self,
        *,
        proof_id: str,
        room_id: str,
        event_digest: str,
        lineage_epoch: str,
        issued_at: float,
        expires_at: float,
    ) -> str:
        body = canonical_json(
            {
                "domain": _ADMISSION_PROOF_DOMAIN.decode("ascii"),
                "schema": ADMISSION_SCHEMA,
                "proof_id": proof_id,
                "room_id": room_id,
                "event_digest": event_digest,
                "lineage_epoch": lineage_epoch,
                "issued_at": issued_at,
                "expires_at": expires_at,
            }
        )
        return hmac.new(self._proof_key, body.encode("ascii"), hashlib.sha256).hexdigest()

    def _compute_file_mac(self, body: dict[str, Any]) -> str:
        payload = canonical_json(
            {
                "domain": _ADMISSION_FILE_DOMAIN.decode("ascii"),
                "body": body,
            }
        )
        return hmac.new(self._file_key, payload.encode("ascii"), hashlib.sha256).hexdigest()

    def _validate_record(self, digest_key: str, rec: Any) -> dict[str, Any]:
        if not _is_sha256_hex(digest_key):
            raise RelayError(400, "ADMISSION_DIGEST_INVALID")
        if not isinstance(rec, dict):
            raise RelayError(400, "ADMISSION_RECORD_INVALID")
        keys = set(rec.keys())
        if keys != _RECORD_KEYS:
            raise RelayError(400, "ADMISSION_RECORD_SCHEMA_INVALID")
        proof_id = non_empty_id(rec["proof_id"], "ADMISSION_PROOF_ID_INVALID")
        room_id = non_empty_id(rec["room_id"], "ADMISSION_ROOM_INVALID")
        event_digest = rec["event_digest"]
        if not _is_sha256_hex(event_digest) or event_digest != digest_key:
            raise RelayError(400, "ADMISSION_DIGEST_INVALID")
        lineage_epoch = non_empty_id(rec["lineage_epoch"], "INVALID_LINEAGE_EPOCH")
        if rec["history_format"] != ADMISSION_SCHEMA:
            raise RelayError(400, "ADMISSION_HISTORY_FORMAT_INVALID")
        issued_at = _validate_finite_float(rec["issued_at"])
        expires_at = _validate_finite_float(rec["expires_at"])
        if expires_at <= issued_at:
            raise RelayError(400, "ADMISSION_TTL_INVALID")
        consumed = rec["consumed"]
        if type(consumed) is not bool:
            raise RelayError(400, "ADMISSION_CONSUMED_INVALID")
        mac = rec["mac"]
        if not _is_sha256_hex(mac):
            raise RelayError(403, "ADMISSION_STORE_TAMPERED")
        expected_mac = self._compute_proof_mac(
            proof_id=proof_id,
            room_id=room_id,
            event_digest=event_digest,
            lineage_epoch=lineage_epoch,
            issued_at=issued_at,
            expires_at=expires_at,
        )
        if not hmac.compare_digest(mac, expected_mac):
            raise RelayError(403, "ADMISSION_STORE_TAMPERED")
        return {
            "proof_id": proof_id,
            "room_id": room_id,
            "event_digest": event_digest,
            "lineage_epoch": lineage_epoch,
            "history_format": ADMISSION_SCHEMA,
            "issued_at": issued_at,
            "expires_at": expires_at,
            "consumed": consumed,
            "mac": mac,
        }

    def _load_unlocked(self) -> dict[str, dict[str, Any]]:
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
            raise RelayError(400, "ADMISSION_STORE_CORRUPT") from exc

        if not isinstance(doc, dict) or set(doc.keys()) != _TOP_LEVEL_KEYS:
            raise RelayError(400, "ADMISSION_SCHEMA_INVALID")
        if doc["schema"] != ADMISSION_SCHEMA:
            raise RelayError(400, "ADMISSION_SCHEMA_INVALID")
        if doc["lineage_epoch"] != self._lineage_epoch:
            raise RelayError(409, "ADMISSION_LINEAGE_MISMATCH")
        _validate_finite_float(doc["updated_at"])
        if type(doc["max_records"]) is not int or doc["max_records"] <= 0:
            raise RelayError(400, "ADMISSION_SCHEMA_INVALID")
        raw_records = doc["records"]
        if not isinstance(raw_records, dict):
            raise RelayError(400, "ADMISSION_SCHEMA_INVALID")
        if len(raw_records) > self._max_records:
            raise RelayError(507, "ADMISSION_CAPACITY_EXHAUSTED")
        stored_mac = doc["mac"]
        if not _is_sha256_hex(stored_mac):
            raise RelayError(403, "ADMISSION_STORE_TAMPERED")
        body = {k: v for k, v in doc.items() if k != "mac"}
        expected_mac = self._compute_file_mac(body)
        if not hmac.compare_digest(stored_mac, expected_mac):
            raise RelayError(403, "ADMISSION_STORE_TAMPERED")

        return {
            digest: self._validate_record(digest, rec)
            for digest, rec in raw_records.items()
        }

    def _save_unlocked(self, records: dict[str, dict[str, Any]], now: float) -> None:
        body = {
            "schema": ADMISSION_SCHEMA,
            "lineage_epoch": self._lineage_epoch,
            "updated_at": round(now, 6),
            "max_records": self._max_records,
            "records": dict(sorted(records.items())),
        }
        payload = {**body, "mac": self._compute_file_mac(body)}
        data = (
            json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
        ).encode("utf-8")
        atomic_write_bytes(self._path, data, mode=0o600, refuse_symlink=True, fsync_dir_after=True)

    def issue_admission(
        self,
        *,
        room_id: str,
        event_id: str,
        ttl_s: float | None = None,
    ) -> AdmissionProof:
        """Issue and durably persist a single authenticated admission proof."""
        clean_room = non_empty_id(room_id, "ADMISSION_ROOM_INVALID")
        assert_no_secret_markers(clean_room)
        event_digest = hash_event_id(event_id)
        if ttl_s is None:
            effective_ttl = self._default_ttl_s
        else:
            effective_ttl = _validate_finite_float(ttl_s, "INVALID_ADMISSION_TTL")
            if effective_ttl <= 0:
                raise RelayError(400, "INVALID_ADMISSION_TTL")

        now = self._now()
        with self._thread_lock:
            with self._lock_context():
                records = self._load_unlocked()
                if event_digest in records:
                    raise RelayError(409, "ADMISSION_ALREADY_ISSUED")
                if len(records) >= self._max_records:
                    raise RelayError(507, "ADMISSION_CAPACITY_EXHAUSTED")
                proof_id = f"adm_{secrets.token_urlsafe(12)}"
                issued_at = now
                expires_at = round(now + effective_ttl, 6)
                mac = self._compute_proof_mac(
                    proof_id=proof_id,
                    room_id=clean_room,
                    event_digest=event_digest,
                    lineage_epoch=self._lineage_epoch,
                    issued_at=issued_at,
                    expires_at=expires_at,
                )
                records[event_digest] = {
                    "proof_id": proof_id,
                    "room_id": clean_room,
                    "event_digest": event_digest,
                    "lineage_epoch": self._lineage_epoch,
                    "history_format": ADMISSION_SCHEMA,
                    "issued_at": issued_at,
                    "expires_at": expires_at,
                    "consumed": False,
                    "mac": mac,
                }
                self._save_unlocked(records, now)
                return AdmissionProof(
                    proof_id=proof_id,
                    room_id=clean_room,
                    event_digest=event_digest,
                    lineage_epoch=self._lineage_epoch,
                    issued_at=issued_at,
                    expires_at=expires_at,
                    mac=mac,
                )

    def _verify_proof_against_records(
        self,
        records: dict[str, dict[str, Any]],
        proof: Any,
        *,
        room_id: str,
        event_digest: str,
        now: float,
        require_unconsumed: bool,
    ) -> dict[str, Any]:
        if not isinstance(proof, AdmissionProof):
            raise RelayError(403, "ADMISSION_PROOF_INVALID")
        if proof.lineage_epoch != self._lineage_epoch:
            raise RelayError(409, "ADMISSION_LINEAGE_MISMATCH")
        if not hmac.compare_digest(proof.room_id, room_id):
            raise RelayError(403, "ADMISSION_ROOM_MISMATCH")
        if not hmac.compare_digest(proof.event_digest, event_digest):
            raise RelayError(403, "ADMISSION_EVENT_MISMATCH")
        expected_mac = self._compute_proof_mac(
            proof_id=proof.proof_id,
            room_id=proof.room_id,
            event_digest=proof.event_digest,
            lineage_epoch=proof.lineage_epoch,
            issued_at=proof.issued_at,
            expires_at=proof.expires_at,
        )
        if not hmac.compare_digest(proof.mac, expected_mac):
            raise RelayError(403, "ADMISSION_PROOF_TAMPERED")
        if now < proof.issued_at or now >= proof.expires_at:
            raise RelayError(409, "ADMISSION_PROOF_EXPIRED")

        rec = records.get(event_digest)
        if rec is None:
            raise RelayError(403, "ADMISSION_RECORD_NOT_FOUND")
        if not hmac.compare_digest(rec["proof_id"], proof.proof_id):
            raise RelayError(403, "ADMISSION_PROOF_MISMATCH")
        if not hmac.compare_digest(rec["room_id"], room_id):
            raise RelayError(403, "ADMISSION_ROOM_MISMATCH")
        if rec["lineage_epoch"] != self._lineage_epoch or rec["history_format"] != ADMISSION_SCHEMA:
            raise RelayError(409, "ADMISSION_LINEAGE_MISMATCH")
        if not hmac.compare_digest(rec["mac"], proof.mac):
            raise RelayError(403, "ADMISSION_PROOF_TAMPERED")
        if require_unconsumed and rec["consumed"]:
            raise RelayError(409, "ADMISSION_PROOF_ALREADY_CONSUMED")
        return rec

    def verify_proof(
        self,
        proof: Any,
        *,
        room_id: str,
        event_id: str,
        require_unconsumed: bool = False,
    ) -> bool:
        """Verify an ``AdmissionProof`` against the persisted authority store."""
        clean_room = non_empty_id(room_id, "ADMISSION_ROOM_INVALID")
        event_digest = hash_event_id(event_id)
        now = self._now()
        with self._thread_lock:
            with self._lock_context():
                records = self._load_unlocked()
                self._verify_proof_against_records(
                    records,
                    proof,
                    room_id=clean_room,
                    event_digest=event_digest,
                    now=now,
                    require_unconsumed=require_unconsumed,
                )
                return True

    def admit_receipt(
        self,
        store: ReceiverCorrelationStore,
        *,
        room_id: str,
        event_id: str,
        proof: AdmissionProof | None = None,
        known_new: Any = None,
    ) -> CorrelationReceipt:
        """Record a receiver receipt using this authority as the sole ``known_new`` seam.

        - Unchecked external ``known_new`` arguments are ALWAYS refused.
        - Retained records and tombstones are always checked first with
          ``known_new=False`` so duplicates increment ``duplicate_count`` and
          tombstones fail closed.
        - When ``store`` is in ``HISTORY_EXHAUSTED_HOLD``, ``known_new=True`` is
          derived ONLY from a valid, unconsumed, post-horizon ``AdmissionProof``
          matching this authority's ``lineage_epoch`` and refuses old-format
          previously-pruned histories (``pruned_duplicate_count_unknown > 0``).
        """
        if known_new is not None:
            raise RelayError(403, "EXTERNAL_KNOWN_NEW_REFUSED")
        clean_room = non_empty_id(room_id, "ADMISSION_ROOM_INVALID")
        event_digest = hash_event_id(event_id)

        recovery = store.evaluate_recovery_state(event_id, sender_dispatched=True)
        if recovery["classification"] != RECOVERY_HISTORY_EXHAUSTED_HOLD:
            return store.record_receipt(event_id, known_new=False)

        if proof is None:
            raise RelayError(409, "CORRELATION_HISTORY_EXHAUSTED")

        summary = store.summary()
        if summary.get("pruned_duplicate_count_unknown", 0) > 0:
            raise RelayError(409, "ADMISSION_LEGACY_HISTORY_REFUSED")
        pruned_through = summary.get("history_pruned_through")
        if pruned_through is None:
            raise RelayError(409, "CORRELATION_HISTORY_EXHAUSTED")

        now = self._now()
        with self._thread_lock:
            with self._lock_context():
                records = self._load_unlocked()
                rec = self._verify_proof_against_records(
                    records,
                    proof,
                    room_id=clean_room,
                    event_digest=event_digest,
                    now=now,
                    require_unconsumed=True,
                )
                if rec["issued_at"] <= pruned_through:
                    raise RelayError(409, "ADMISSION_PRE_HORIZON_REFUSED")
                rec["consumed"] = True
                self._save_unlocked(records, now)

        return store.record_receipt(event_id, known_new=True)

    def summary(self) -> dict[str, Any]:
        """Return redacted authority metrics (zero secrets, zero raw event IDs)."""
        with self._thread_lock:
            with self._lock_context():
                records = self._load_unlocked()
                consumed_count = sum(1 for rec in records.values() if rec["consumed"])
                return {
                    "schema": ADMISSION_SCHEMA,
                    "lineage_epoch": self._lineage_epoch,
                    "record_count": len(records),
                    "consumed_count": consumed_count,
                    "max_records": self._max_records,
                    "persisted": True,
                }
