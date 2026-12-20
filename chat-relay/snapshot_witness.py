"""External monotonic snapshot-rollback witness helper (zero external dependencies).

Implements the optional checkpoint/witness contract documented in
chat-relay/DURABLE_MAILBOX.md:
1. Separate restore/admin domain from journal.sqlite / stage2_messenger.sqlite.
2. Monotonic CAS stamp: (epoch, seq, state_mac_digest, wall_high_ms).
3. Fail-closed on skew, rollback, regression, or unavailability (HOLD without
   auto-resetting or replaying).
4. Zero secret leakage: stores only opaque integers and SHA-256 digests, never
   message bodies, role tokens, or master secrets.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from threading import RLock

from durable_mailbox import DurableRefused

WITNESS_SCHEMA = 1


def digest_state_mac(state_mac: str) -> str:
    """Return the SHA-256 hex digest of an in-database HMAC state_mac string."""
    if type(state_mac) is not str or not state_mac:
        raise WitnessHoldError("WITNESS_INVALID_CHECKPOINT")
    return hashlib.sha256(state_mac.encode("ascii")).hexdigest()


class WitnessHoldError(DurableRefused):
    """Fail-closed HOLD raised on rollback, skew, regression, or unavailability."""


@dataclass(frozen=True)
class WitnessCheckpoint:
    """Opaque monotonic witness metadata (no bodies, tokens, or secrets)."""

    epoch: int
    seq: int
    state_mac_digest: str
    wall_high_ms: int

    def __post_init__(self) -> None:
        if type(self.epoch) is not int or self.epoch < 0:
            raise WitnessHoldError("WITNESS_INVALID_CHECKPOINT")
        if type(self.seq) is not int or self.seq < 0:
            raise WitnessHoldError("WITNESS_INVALID_CHECKPOINT")
        if type(self.wall_high_ms) is not int or self.wall_high_ms < 0:
            raise WitnessHoldError("WITNESS_INVALID_CHECKPOINT")
        if (
            type(self.state_mac_digest) is not str
            or len(self.state_mac_digest) != 64
            or not all(ch in "0123456789abcdef" for ch in self.state_mac_digest)
        ):
            raise WitnessHoldError("WITNESS_INVALID_CHECKPOINT")

    def to_dict(self) -> dict:
        return {
            "epoch": self.epoch,
            "seq": self.seq,
            "state_mac_digest": self.state_mac_digest,
            "wall_high_ms": self.wall_high_ms,
        }

    @classmethod
    def from_dict(cls, data: object) -> "WitnessCheckpoint":
        if not isinstance(data, dict):
            raise WitnessHoldError("WITNESS_INVALID_CHECKPOINT")
        expected_keys = {"epoch", "seq", "state_mac_digest", "wall_high_ms"}
        if set(data) != expected_keys:
            raise WitnessHoldError("WITNESS_INVALID_CHECKPOINT")
        return cls(
            epoch=data["epoch"],
            seq=data["seq"],
            state_mac_digest=data["state_mac_digest"],
            wall_high_ms=data["wall_high_ms"],
        )


class MonotonicSnapshotWitness:
    """In-memory monotonic CAS witness implementing the DURABLE_MAILBOX contract."""

    def __init__(self, initial_head: WitnessCheckpoint | None = None):
        self._lock = RLock()
        self._head: WitnessCheckpoint | None = initial_head
        self._available = True

    def set_available(self, available: bool) -> None:
        with self._lock:
            self._available = bool(available)

    def head(self) -> WitnessCheckpoint | None:
        with self._lock:
            self._require_available()
            return self._head

    def commit(
        self, expected_seq: int | None, next_checkpoint: WitnessCheckpoint
    ) -> WitnessCheckpoint:
        """Atomically advance the witness head via monotonic compare-and-swap."""
        if not isinstance(next_checkpoint, WitnessCheckpoint):
            raise WitnessHoldError("WITNESS_INVALID_CHECKPOINT")
        with self._lock:
            self._require_available()
            current = self._head
            if current is None:
                if expected_seq is not None:
                    raise WitnessHoldError("WITNESS_CAS_MISMATCH")
                self._head = next_checkpoint
                self._persist(next_checkpoint)
                return next_checkpoint

            if expected_seq != current.seq:
                raise WitnessHoldError("WITNESS_CAS_MISMATCH")
            if next_checkpoint.epoch < current.epoch:
                raise WitnessHoldError("WITNESS_EPOCH_REGRESSION")
            if next_checkpoint.seq < current.seq:
                raise WitnessHoldError("WITNESS_ROLLBACK_DETECTED")
            if next_checkpoint.wall_high_ms < current.wall_high_ms:
                raise WitnessHoldError("WITNESS_CLOCK_REGRESSION")
            if next_checkpoint.seq == current.seq:
                if (
                    next_checkpoint.epoch != current.epoch
                    or next_checkpoint.state_mac_digest != current.state_mac_digest
                ):
                    raise WitnessHoldError("WITNESS_DIGEST_MISMATCH")
                return current

            self._head = next_checkpoint
            self._persist(next_checkpoint)
            return next_checkpoint

    def verify_head(self, local_checkpoint: WitnessCheckpoint) -> None:
        """Verify local SQLite metadata against the witness head; fail closed on skew."""
        if not isinstance(local_checkpoint, WitnessCheckpoint):
            raise WitnessHoldError("WITNESS_INVALID_CHECKPOINT")
        with self._lock:
            self._require_available()
            current = self._head
            if current is None:
                return
            if local_checkpoint.epoch < current.epoch:
                raise WitnessHoldError("WITNESS_EPOCH_REGRESSION")
            if local_checkpoint.seq < current.seq:
                raise WitnessHoldError("WITNESS_ROLLBACK_DETECTED")
            if local_checkpoint.wall_high_ms < current.wall_high_ms:
                raise WitnessHoldError("WITNESS_CLOCK_REGRESSION")
            if (
                local_checkpoint.epoch != current.epoch
                or local_checkpoint.seq != current.seq
                or local_checkpoint.state_mac_digest != current.state_mac_digest
            ):
                raise WitnessHoldError("WITNESS_DIGEST_MISMATCH")

    def _require_available(self) -> None:
        if not self._available:
            raise WitnessHoldError("WITNESS_UNAVAILABLE")

    def _persist(self, checkpoint: WitnessCheckpoint) -> None:
        """Subclasses may override to durably store the witness head."""


class FileBackedSnapshotWitness(MonotonicSnapshotWitness):
    """Minimal stdlib JSON file-backed witness (separate path from the DB file)."""

    def __init__(self, path: Path):
        if not isinstance(path, Path) or not path.is_absolute():
            raise WitnessHoldError("WITNESS_PATH_REFUSED")
        self._path = path
        initial = self._load()
        super().__init__(initial_head=initial)

    def _load(self) -> WitnessCheckpoint | None:
        if not self._path.exists() and not self._path.is_symlink():
            return None
        info = os.lstat(self._path)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise WitnessHoldError("WITNESS_PATH_REFUSED")
        if os.name == "posix" and stat.S_IMODE(info.st_mode) != 0o600:
            raise WitnessHoldError("WITNESS_PATH_REFUSED")
        try:
            raw = self._path.read_text(encoding="ascii")
            data = json.loads(raw)
        except (OSError, UnicodeError, json.JSONDecodeError):
            raise WitnessHoldError("WITNESS_INVALID_CHECKPOINT") from None
        if not isinstance(data, dict) or data.get("schema") != WITNESS_SCHEMA:
            raise WitnessHoldError("WITNESS_INVALID_CHECKPOINT")
        return WitnessCheckpoint.from_dict(data.get("head"))

    def _persist(self, checkpoint: WitnessCheckpoint) -> None:
        payload = json.dumps(
            {"schema": WITNESS_SCHEMA, "head": checkpoint.to_dict()},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        tmp = self._path.with_name(f"{self._path.name}.tmp.{os.getpid()}")
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            if os.name == "posix":
                os.chmod(tmp, 0o600)
            os.replace(tmp, self._path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
