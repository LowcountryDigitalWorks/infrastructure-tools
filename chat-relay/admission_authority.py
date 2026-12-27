"""Authenticated durable admission-authority seam for ``receiver_correlation``.

Zero external dependencies (Python 3.11+ stdlib only).

Addresses TR ``#446`` (`#207#issuecomment-8104093181`) and TR ``#450``
(`#207#issuecomment-8106405827`):
- Issues and persists HMAC-SHA256-authenticated, digest-only room/message
  admission records atomically to disk (``0600``, ``O_NOFOLLOW | O_CLOEXEC``,
  ``S_ISREG``, strict RFC 8259 JSON, ``advisory_file_lock``).
- Never logs or persists raw secrets or raw ``event_id`` values.
- Is the ONLY source allowed to derive ``known_new=True`` when invoking
  ``ReceiverCorrelationStore.record_receipt()``.
- Rejects unchecked external ``known_new`` flags.
- Requires durable trusted admission evidence on EVERY new identity, including
  initial pre-prune receipts (so ``record_count`` is never ``0`` for admitted
  receipts).
- Binds lineage strictly to both ``lineage_epoch`` and the exact receiver
  ledger identifier (derived from the persisted store path or explicitly
  configured), refusing uncertain missing/legacy state.
- Uses an explicit recoverable ``ISSUED -> PREPARED -> CONSUMED`` disposition
  across the separate authority and correlation stores so crashes or errors
  between proof preparation and ``RECEIVED`` commit can be safely reconciled
  after restart.
- Samples wall clock inside the acquired lock for all mutation/verification
  decisions.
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
    RECOVERY_HORIZON_EXPIRED_HOLD,
    RECOVERY_TOMBSTONED_HOLD,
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

ADMISSION_SCHEMA = "crewstew-admission-authority-v2"
_ADMISSION_FILE_DOMAIN = b"crewstew-admission-authority-file-v2"
_ADMISSION_PROOF_DOMAIN = b"crewstew-admission-authority-proof-v2"
DEFAULT_ADMISSION_TTL_S = 3600.0
DEFAULT_MAX_ADMISSIONS = 4096
DEFAULT_LOCK_TIMEOUT_S = 5.0

DISPOSITION_ISSUED = "ISSUED"
DISPOSITION_PREPARED = "PREPARED"
DISPOSITION_CONSUMED = "CONSUMED"
_VALID_DISPOSITIONS = frozenset(
    {DISPOSITION_ISSUED, DISPOSITION_PREPARED, DISPOSITION_CONSUMED}
)

_TOP_LEVEL_KEYS = frozenset(
    {
        "schema",
        "lineage_epoch",
        "ledger_id",
        "updated_at",
        "max_records",
        "records",
        "mac",
    }
)
_RECORD_KEYS = frozenset(
    {
        "proof_id",
        "room_id",
        "event_digest",
        "lineage_epoch",
        "ledger_id",
        "history_format",
        "issued_at",
        "expires_at",
        "disposition",
        "prepared_at",
        "consumed_at",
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


def _get_store_ledger_id(store: ReceiverCorrelationStore) -> str:
    """Verify persisted store integrity and return its cryptographic ledger ID."""
    if store.path is None:
        raise RelayError(409, "ADMISSION_LEDGER_UNPERSISTED")
    verify = getattr(store, "verify_integrity", None)
    if callable(verify) and (getattr(store, "_ledger_id_loaded", False) or store.path.exists()):
        verify()
    ledger_id = getattr(store, "ledger_id", None)
    if not _is_sha256_hex(ledger_id):
        raise RelayError(409, "ADMISSION_LEDGER_UNBOUND")
    return ledger_id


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
    ledger_id: str | None = None


class AdmissionAuthority:
    """Durable HMAC-authenticated admission-authority seam for ``receiver_correlation``."""

    def __init__(
        self,
        path: str | Path,
        *,
        master_secret: bytes,
        lineage_epoch: str = "v1",
        ledger_id: str | None = None,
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
        if ledger_id is not None:
            ledger_id = non_empty_id(ledger_id, "INVALID_LEDGER_ID")

        self._path = Path(path)
        self._lineage_epoch = non_empty_id(lineage_epoch, "INVALID_LINEAGE_EPOCH")
        self._ledger_id: str | None = ledger_id
        self._file_key = derive_mac_key(bytes(master_secret), _ADMISSION_FILE_DOMAIN)
        self._proof_key = derive_mac_key(bytes(master_secret), _ADMISSION_PROOF_DOMAIN)
        self._max_records = max_records
        self._default_ttl_s = float(default_ttl_s)
        self._lock_timeout_s = float(lock_timeout_s)
        self._clock: Callable[[], float] = clock or time.time
        self._thread_lock = threading.Lock()
        self._initialized = False

        if self._path.is_symlink():
            raise RelayError(403, "SYMLINK_REFUSED")
        if self._path.exists():
            with self._lock_context():
                self._load_unlocked()
            self._initialized = True
        else:
            lock_path = self._path.with_name(f"{self._path.name}.lock")
            if lock_path.exists():
                raise RelayError(403, "ADMISSION_STORE_MISSING")

    @property
    def path(self) -> Path:
        return self._path

    @property
    def lineage_epoch(self) -> str:
        return self._lineage_epoch

    @property
    def ledger_id(self) -> str | None:
        return self._ledger_id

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
        ledger_id: str | None,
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
                "ledger_id": ledger_id,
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
        rec_ledger_id = rec["ledger_id"]
        if rec_ledger_id is None:
            raise RelayError(409, "ADMISSION_LINEAGE_MISMATCH")
        rec_ledger_id = non_empty_id(rec_ledger_id, "INVALID_LEDGER_ID")
        if rec["history_format"] != ADMISSION_SCHEMA:
            raise RelayError(400, "ADMISSION_HISTORY_FORMAT_INVALID")
        issued_at = _validate_finite_float(rec["issued_at"])
        expires_at = _validate_finite_float(rec["expires_at"])
        if expires_at <= issued_at:
            raise RelayError(400, "ADMISSION_TTL_INVALID")
        disposition = rec["disposition"]
        if type(disposition) is not str or disposition not in _VALID_DISPOSITIONS:
            raise RelayError(400, "ADMISSION_DISPOSITION_INVALID")
        prepared_at = rec["prepared_at"]
        consumed_at = rec["consumed_at"]
        if disposition == DISPOSITION_ISSUED:
            if prepared_at is not None or consumed_at is not None:
                raise RelayError(400, "ADMISSION_DISPOSITION_INVALID")
        elif disposition == DISPOSITION_PREPARED:
            prepared_at = _validate_finite_float(prepared_at)
            if prepared_at < issued_at or consumed_at is not None:
                raise RelayError(400, "ADMISSION_DISPOSITION_INVALID")
        elif disposition == DISPOSITION_CONSUMED:
            prepared_at = _validate_finite_float(prepared_at)
            consumed_at = _validate_finite_float(consumed_at)
            if prepared_at < issued_at or consumed_at < prepared_at:
                raise RelayError(400, "ADMISSION_DISPOSITION_INVALID")
        mac = rec["mac"]
        if not _is_sha256_hex(mac):
            raise RelayError(403, "ADMISSION_STORE_TAMPERED")
        expected_mac = self._compute_proof_mac(
            proof_id=proof_id,
            room_id=room_id,
            event_digest=event_digest,
            lineage_epoch=lineage_epoch,
            ledger_id=rec_ledger_id,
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
            "ledger_id": rec_ledger_id,
            "history_format": ADMISSION_SCHEMA,
            "issued_at": issued_at,
            "expires_at": expires_at,
            "disposition": disposition,
            "prepared_at": prepared_at,
            "consumed_at": consumed_at,
            "mac": mac,
        }

    def _load_unlocked(self) -> dict[str, dict[str, Any]]:
        if self._path.is_symlink():
            raise RelayError(403, "SYMLINK_REFUSED")
        if not self._path.exists():
            if self._initialized:
                raise RelayError(403, "ADMISSION_STORE_MISSING")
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
        stored_ledger_id = doc["ledger_id"]
        if stored_ledger_id is not None:
            stored_ledger_id = non_empty_id(stored_ledger_id, "INVALID_LEDGER_ID")
            if self._ledger_id is not None and stored_ledger_id != self._ledger_id:
                raise RelayError(409, "ADMISSION_LINEAGE_MISMATCH")
            self._ledger_id = stored_ledger_id
        elif self._ledger_id is not None:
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

        self._initialized = True
        return {
            digest: self._validate_record(digest, rec)
            for digest, rec in raw_records.items()
        }

    def _save_unlocked(self, records: dict[str, dict[str, Any]], now: float) -> None:
        body = {
            "schema": ADMISSION_SCHEMA,
            "lineage_epoch": self._lineage_epoch,
            "ledger_id": self._ledger_id,
            "updated_at": round(now, 6),
            "max_records": self._max_records,
            "records": dict(sorted(records.items())),
        }
        payload = {**body, "mac": self._compute_file_mac(body)}
        data = (
            json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
        ).encode("utf-8")
        atomic_write_bytes(self._path, data, mode=0o600, refuse_symlink=True, fsync_dir_after=True)
        self._initialized = True

    def _check_or_bind_ledger(self, store: ReceiverCorrelationStore) -> str:
        store_ledger_id = _get_store_ledger_id(store)
        if self._ledger_id is None:
            self._ledger_id = store_ledger_id
        elif not hmac.compare_digest(self._ledger_id, store_ledger_id):
            raise RelayError(409, "ADMISSION_LINEAGE_MISMATCH")
        return self._ledger_id

    def bind_ledger(self, store: ReceiverCorrelationStore) -> str:
        """Explicitly bind and persist this authority to a receiver ledger identity."""
        if hasattr(store, "ensure_persisted"):
            store.ensure_persisted()
        store_ledger_id = _get_store_ledger_id(store)
        with self._thread_lock:
            with self._lock_context():
                now = self._now()
                records = self._load_unlocked()
                if self._ledger_id is None:
                    self._ledger_id = store_ledger_id
                    self._save_unlocked(records, now)
                elif not hmac.compare_digest(self._ledger_id, store_ledger_id):
                    raise RelayError(409, "ADMISSION_LINEAGE_MISMATCH")
                return self._ledger_id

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

        with self._thread_lock:
            with self._lock_context():
                now = self._now()
                records = self._load_unlocked()
                if event_digest in records:
                    raise RelayError(409, "ADMISSION_ALREADY_ISSUED")
                if len(records) >= self._max_records:
                    raise RelayError(507, "ADMISSION_CAPACITY_EXHAUSTED")
                proof_id = f"adm_{secrets.token_urlsafe(12)}"
                issued_at = now
                expires_at = round(now + effective_ttl, 6)
                if self._ledger_id is None:
                    raise RelayError(409, "ADMISSION_LEDGER_UNBOUND")
                bound_ledger = self._ledger_id
                mac = self._compute_proof_mac(
                    proof_id=proof_id,
                    room_id=clean_room,
                    event_digest=event_digest,
                    lineage_epoch=self._lineage_epoch,
                    ledger_id=bound_ledger,
                    issued_at=issued_at,
                    expires_at=expires_at,
                )
                records[event_digest] = {
                    "proof_id": proof_id,
                    "room_id": clean_room,
                    "event_digest": event_digest,
                    "lineage_epoch": self._lineage_epoch,
                    "ledger_id": bound_ledger,
                    "history_format": ADMISSION_SCHEMA,
                    "issued_at": issued_at,
                    "expires_at": expires_at,
                    "disposition": DISPOSITION_ISSUED,
                    "prepared_at": None,
                    "consumed_at": None,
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
                    ledger_id=bound_ledger,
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
        allow_prepared: bool = False,
        expected_ledger_id: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(proof, AdmissionProof):
            raise RelayError(403, "ADMISSION_PROOF_INVALID")
        if proof.lineage_epoch != self._lineage_epoch:
            raise RelayError(409, "ADMISSION_LINEAGE_MISMATCH")
        if proof.ledger_id is None or expected_ledger_id is None:
            raise RelayError(409, "ADMISSION_LINEAGE_MISMATCH")
        if not hmac.compare_digest(proof.ledger_id, expected_ledger_id):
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
            ledger_id=proof.ledger_id,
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
        if rec["ledger_id"] is None or expected_ledger_id is None:
            raise RelayError(409, "ADMISSION_LINEAGE_MISMATCH")
        if not hmac.compare_digest(rec["ledger_id"], expected_ledger_id):
            raise RelayError(409, "ADMISSION_LINEAGE_MISMATCH")
        if not hmac.compare_digest(rec["mac"], proof.mac):
            raise RelayError(403, "ADMISSION_PROOF_TAMPERED")
        if require_unconsumed:
            if rec["disposition"] == DISPOSITION_CONSUMED:
                raise RelayError(409, "ADMISSION_PROOF_ALREADY_CONSUMED")
            if rec["disposition"] == DISPOSITION_PREPARED and not allow_prepared:
                raise RelayError(409, "ADMISSION_PROOF_PREPARED_PENDING_RECOVERY")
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
        with self._thread_lock:
            with self._lock_context():
                now = self._now()
                records = self._load_unlocked()
                self._verify_proof_against_records(
                    records,
                    proof,
                    room_id=clean_room,
                    event_digest=event_digest,
                    now=now,
                    require_unconsumed=require_unconsumed,
                    expected_ledger_id=self._ledger_id,
                )
                return True

    def _mark_consumed_unlocked(self, event_digest: str, now: float) -> None:
        records = self._load_unlocked()
        rec = records.get(event_digest)
        if rec is not None and rec["disposition"] != DISPOSITION_CONSUMED:
            if rec["prepared_at"] is None:
                rec["prepared_at"] = now
            rec["disposition"] = DISPOSITION_CONSUMED
            rec["consumed_at"] = max(now, rec["prepared_at"])
            self._save_unlocked(records, now)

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
        - Binds strictly to the exact receiver ledger identifier/epoch and refuses
          mismatched or unpersisted stores.
        - Retained records and tombstones are checked first with ``known_new=False``
          so duplicates increment ``duplicate_count`` and tombstones fail closed.
          If a previously ``PREPARED`` authority record exists for a now-present
          receipt (crash between ``record_receipt`` and ``CONSUMED``), it is
          reconciled forward to ``CONSUMED``.
        - EVERY new identity (both initial pre-prune receipts and post-horizon
          receipts) requires a valid, unconsumed (or recoverable ``PREPARED``)
          ``AdmissionProof`` persisted in this authority.
        - Transitions ``ISSUED -> PREPARED`` durably before calling
          ``store.record_receipt(...)``, then transitions ``PREPARED -> CONSUMED``
          durably on success. If ``record_receipt`` fails, the record stays in
          ``PREPARED`` so recovery can finish or reconcile safely after restart.
        """
        if known_new is not None:
            raise RelayError(403, "EXTERNAL_KNOWN_NEW_REFUSED")
        clean_room = non_empty_id(room_id, "ADMISSION_ROOM_INVALID")
        event_digest = hash_event_id(event_id)

        store_ledger_id = _get_store_ledger_id(store)
        with self._thread_lock:
            with self._lock_context():
                now_bind = self._now()
                existing_records = self._load_unlocked()
                if self._ledger_id is None:
                    self._ledger_id = store_ledger_id
                    if self._initialized:
                        self._save_unlocked(existing_records, now_bind)
                elif not hmac.compare_digest(self._ledger_id, store_ledger_id):
                    raise RelayError(409, "ADMISSION_LINEAGE_MISMATCH")

        recovery = store.evaluate_recovery_state(event_id, sender_dispatched=True)
        classification = recovery["classification"]

        # Existing retained record or tombstone in receiver store.
        if recovery["stage"] is not None or classification in (
            RECOVERY_TOMBSTONED_HOLD,
            RECOVERY_HORIZON_EXPIRED_HOLD,
        ):
            receipt = store.record_receipt(event_id, known_new=False)
            # Reconcile forward if a crash left this identity in PREPARED.
            with self._thread_lock:
                with self._lock_context():
                    now = self._now()
                    self._mark_consumed_unlocked(event_digest, now)
            return receipt

        is_post_horizon = classification == RECOVERY_HISTORY_EXHAUSTED_HOLD
        if proof is None:
            if is_post_horizon:
                raise RelayError(409, "CORRELATION_HISTORY_EXHAUSTED")
            raise RelayError(403, "ADMISSION_PROOF_REQUIRED")

        summary = store.summary()
        if summary.get("pruned_duplicate_count_unknown", 0) > 0:
            raise RelayError(409, "ADMISSION_LEGACY_HISTORY_REFUSED")
        pruned_through = summary.get("history_pruned_through")
        if is_post_horizon and pruned_through is None:
            raise RelayError(409, "CORRELATION_HISTORY_EXHAUSTED")

        # Phase 1: Verify proof & durably persist PREPARED disposition.
        with self._thread_lock:
            with self._lock_context():
                now = self._now()
                records = self._load_unlocked()
                rec = self._verify_proof_against_records(
                    records,
                    proof,
                    room_id=clean_room,
                    event_digest=event_digest,
                    now=now,
                    require_unconsumed=True,
                    allow_prepared=True,
                    expected_ledger_id=store_ledger_id,
                )
                if is_post_horizon and pruned_through is not None and rec["issued_at"] <= pruned_through:
                    raise RelayError(409, "ADMISSION_PRE_HORIZON_REFUSED")
                if rec["disposition"] == DISPOSITION_ISSUED:
                    rec["disposition"] = DISPOSITION_PREPARED
                    rec["prepared_at"] = now
                    self._save_unlocked(records, now)

        # Phase 2: Commit RECEIVED to receiver correlation store.
        # If this raises/crashes, authority remains durably in PREPARED for recovery.
        receipt = store.record_receipt(event_id, known_new=is_post_horizon)

        # Phase 3: Durably finalize CONSUMED disposition.
        with self._thread_lock:
            with self._lock_context():
                now_done = self._now()
                self._mark_consumed_unlocked(event_digest, now_done)

        return receipt

    def summary(self) -> dict[str, Any]:
        """Return redacted authority metrics (zero secrets, zero raw event IDs)."""
        with self._thread_lock:
            with self._lock_context():
                records = self._load_unlocked()
                prepared_count = sum(
                    1 for rec in records.values() if rec["disposition"] == DISPOSITION_PREPARED
                )
                consumed_count = sum(
                    1 for rec in records.values() if rec["disposition"] == DISPOSITION_CONSUMED
                )
                return {
                    "schema": ADMISSION_SCHEMA,
                    "lineage_epoch": self._lineage_epoch,
                    "ledger_id": self._ledger_id,
                    "record_count": len(records),
                    "prepared_count": prepared_count,
                    "consumed_count": consumed_count,
                    "max_records": self._max_records,
                    "persisted": True,
                }
