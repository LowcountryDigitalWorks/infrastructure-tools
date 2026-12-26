"""Stage 5 v0 continuity handoff state machine (zero external dependencies).

Reuses Stage 3 lifecycle states and principal exclusion rules to prove:
1. Primary capacity blocked (PRIMARY_BLOCKED).
2. Explicit predecessor terminal (TERMINAL_RESULT / TERMINATED) or
   NEVER_STARTED + NO_RESUME verification. Blocks transfer on UNKNOWN_TIMEOUT,
   unconfirmed CANCEL_REQUESTED, or any active/in-flight run with
   409 HANDOFF_PREDECESSOR_ACTIVE.
3. Admitted eligible alternate (excluding muse/vesper, distinct from primary,
   and possessing required capabilities).
4. Same task_id / candidate_id / scope_digest carried across handoff.
5. Single terminal result with zero duplicate writers.
6. Keyed HMAC-SHA256 snapshot seal (fail-closed DURABLE_TAMPER).

Synthetic/public data only. No standing listener. No secrets.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from threading import RLock

from durable_mailbox import DurableRefused
from relay import RelayError, role_name
from stage3_adapters import (
    EXCLUDED_PRINCIPALS,
    STATE_ACCEPTED,
    STATE_CANCEL_REQUESTED,
    STATE_DELIVERED,
    STATE_NO_RESUME,
    STATE_PERSISTED,
    STATE_QUEUED,
    STATE_RECIPIENT_ACK,
    STATE_STARTED,
    STATE_TERMINAL_RESULT,
    STATE_TERMINATED,
    STATE_UNKNOWN_TIMEOUT,
    PrincipalBinding,
    default_participant_registry,
)

STAGE5_CONTRACT_VERSION = "v0"
_STAGE5_KEY_DOMAIN = b"LDW/chat-relay/stage5/v0/snapshot-key"
_STAGE5_SNAPSHOT_DOMAIN = "LDW/chat-relay/stage5/v0/snapshot"

# Continuity states
CONTINUITY_PRIMARY_ACTIVE = "PRIMARY_ACTIVE"
CONTINUITY_PRIMARY_BLOCKED = "PRIMARY_BLOCKED"
CONTINUITY_PREDECESSOR_RELEASED = "PREDECESSOR_RELEASED"
CONTINUITY_HANDED_OFF = "HANDED_OFF"
CONTINUITY_TERMINAL_RESULT = "TERMINAL_RESULT"

# Predecessor states that block handoff transfer (409 HANDOFF_PREDECESSOR_ACTIVE)
_BLOCKING_PREDECESSOR_STATES = frozenset({
    STATE_PERSISTED,
    STATE_DELIVERED,
    STATE_RECIPIENT_ACK,
    STATE_ACCEPTED,
    STATE_QUEUED,
    STATE_STARTED,
    STATE_CANCEL_REQUESTED,
    STATE_UNKNOWN_TIMEOUT,
})

# Predecessor states allowed to release a task for handoff
_RELEASE_TERMINAL_STATES = frozenset({STATE_TERMINAL_RESULT, STATE_TERMINATED})
_RELEASE_NEVER_STARTED_STATE = "NEVER_STARTED"


def _non_empty_id(value: object, error_code: str) -> str:
    if type(value) is not str:
        raise RelayError(400, error_code)
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 128 or not cleaned.isascii():
        raise RelayError(400, error_code)
    if any(ch.isspace() for ch in cleaned):
        raise RelayError(400, error_code)
    return cleaned


class Stage5ContinuityCoordinator:
    """Continuity handoff coordinator enforcing single-writer terminal results."""

    def __init__(
        self,
        *,
        registry: dict[str, PrincipalBinding] | None = None,
        capabilities: dict[str, frozenset[str] | set[str]] | None = None,
        master_secret: bytes | None = None,
        clock=None,
    ):
        self._registry = dict(
            registry if registry is not None else default_participant_registry()
        )
        self._capabilities: dict[str, frozenset[str]] = (
            {k: frozenset(v) for k, v in capabilities.items()}
            if capabilities is not None
            else {
                pid: frozenset({"relay_poll", "synthetic_exec"})
                for pid, b in self._registry.items()
                if not b.excluded
            }
        )
        secret = master_secret if master_secret is not None else b"stage5-v0-default-seal-key"
        self._mac_key = hmac.new(secret, _STAGE5_KEY_DOMAIN, hashlib.sha256).digest()
        self._clock = clock if clock is not None else time.time
        self._lock = RLock()
        self._handoffs: dict[str, dict] = {}

    def open_task(
        self,
        task_id: str,
        candidate_id: str,
        scope_digest: str,
        primary_principal_id: str,
        *,
        required_capabilities: frozenset[str] | set[str] | list[str] | tuple[str, ...] = (),
    ) -> dict:
        tid = _non_empty_id(task_id, "INVALID_TASK_ID")
        cid = _non_empty_id(candidate_id, "INVALID_CANDIDATE_ID")
        scope = _non_empty_id(scope_digest, "INVALID_SCOPE_DIGEST")
        primary = self._require_admitted_principal(primary_principal_id)
        req_caps = tuple(sorted(set(required_capabilities)))
        for cap in req_caps:
            if type(cap) is not str or not cap.strip():
                raise RelayError(400, "INVALID_CAPABILITY")

        with self._lock:
            if tid in self._handoffs:
                raise RelayError(409, "TASK_ALREADY_EXISTS")
            now = float(self._clock())
            record = {
                "task_id": tid,
                "candidate_id": cid,
                "scope_digest": scope,
                "required_capabilities": list(req_caps),
                "primary_principal_id": primary,
                "active_writer": primary,
                "alternate_principal_id": None,
                "continuity_state": CONTINUITY_PRIMARY_ACTIVE,
                "block_reason": None,
                "predecessor_state": None,
                "predecessor_no_resume": False,
                "terminal_result": None,
                "terminal_writer": None,
                "history": [
                    {
                        "state": CONTINUITY_PRIMARY_ACTIVE,
                        "actor": primary,
                        "at": now,
                    }
                ],
            }
            self._handoffs[tid] = record
            return self._public_record(record)

    def mark_primary_blocked(self, task_id: str, reason: str) -> dict:
        tid = _non_empty_id(task_id, "INVALID_TASK_ID")
        if type(reason) is not str or not reason.strip():
            raise RelayError(400, "INVALID_BLOCK_REASON")
        with self._lock:
            record = self._require_task(tid)
            if record["continuity_state"] != CONTINUITY_PRIMARY_ACTIVE:
                raise RelayError(409, "INVALID_CONTINUITY_TRANSITION")
            record["continuity_state"] = CONTINUITY_PRIMARY_BLOCKED
            record["block_reason"] = reason.strip()[:200]
            record["history"].append(
                {
                    "state": CONTINUITY_PRIMARY_BLOCKED,
                    "actor": record["primary_principal_id"],
                    "at": float(self._clock()),
                }
            )
            return self._public_record(record)

    def verify_predecessor_released(
        self,
        task_id: str,
        predecessor_state: str,
        *,
        no_resume_confirmed: bool = False,
    ) -> dict:
        """Verify predecessor is terminal or NEVER_STARTED + NO_RESUME before handoff."""
        tid = _non_empty_id(task_id, "INVALID_TASK_ID")
        if type(predecessor_state) is not str:
            raise RelayError(400, "INVALID_PREDECESSOR_STATE")
        if type(no_resume_confirmed) is not bool:
            raise RelayError(400, "INVALID_NO_RESUME_FLAG")

        with self._lock:
            record = self._require_task(tid)
            if record["continuity_state"] != CONTINUITY_PRIMARY_BLOCKED:
                raise RelayError(409, "INVALID_CONTINUITY_TRANSITION")

            if predecessor_state in _BLOCKING_PREDECESSOR_STATES:
                raise RelayError(409, "HANDOFF_PREDECESSOR_ACTIVE")

            is_terminal = predecessor_state in _RELEASE_TERMINAL_STATES
            is_never_started_safe = (
                predecessor_state == _RELEASE_NEVER_STARTED_STATE and no_resume_confirmed
            )
            is_explicit_no_resume = predecessor_state == STATE_NO_RESUME and no_resume_confirmed

            if not (is_terminal or is_never_started_safe or is_explicit_no_resume):
                if predecessor_state in (_RELEASE_NEVER_STARTED_STATE, STATE_NO_RESUME):
                    raise RelayError(409, "NO_RESUME_REQUIRED")
                raise RelayError(400, "INVALID_PREDECESSOR_STATE")

            record["continuity_state"] = CONTINUITY_PREDECESSOR_RELEASED
            record["predecessor_state"] = predecessor_state
            record["predecessor_no_resume"] = no_resume_confirmed
            record["active_writer"] = None
            record["history"].append(
                {
                    "state": CONTINUITY_PREDECESSOR_RELEASED,
                    "actor": record["primary_principal_id"],
                    "at": float(self._clock()),
                }
            )
            return self._public_record(record)

    def admit_handoff(
        self,
        task_id: str,
        alternate_principal_id: str,
        *,
        candidate_id: str,
        scope_digest: str,
    ) -> dict:
        """Transfer single-writer ownership to an eligible alternate on same scope."""
        tid = _non_empty_id(task_id, "INVALID_TASK_ID")
        cid = _non_empty_id(candidate_id, "INVALID_CANDIDATE_ID")
        scope = _non_empty_id(scope_digest, "INVALID_SCOPE_DIGEST")
        alternate = self._require_admitted_principal(alternate_principal_id)

        with self._lock:
            record = self._require_task(tid)
            if record["continuity_state"] != CONTINUITY_PREDECESSOR_RELEASED:
                raise RelayError(409, "HANDOFF_PREDECESSOR_ACTIVE")
            if alternate == record["primary_principal_id"]:
                raise RelayError(409, "HANDOFF_SAME_PRINCIPAL")
            if cid != record["candidate_id"] or scope != record["scope_digest"]:
                raise RelayError(409, "HANDOFF_SCOPE_MISMATCH")

            req_caps = set(record["required_capabilities"])
            alt_caps = self._capabilities.get(alternate, frozenset())
            if not (req_caps <= alt_caps):
                raise RelayError(403, "CAPABILITY_MISMATCH")

            record["continuity_state"] = CONTINUITY_HANDED_OFF
            record["alternate_principal_id"] = alternate
            record["active_writer"] = alternate
            record["history"].append(
                {
                    "state": CONTINUITY_HANDED_OFF,
                    "actor": alternate,
                    "at": float(self._clock()),
                }
            )
            return self._public_record(record)

    def record_terminal_result(
        self, task_id: str, writer_principal_id: str, result_digest: str
    ) -> dict:
        """Record the single authoritative terminal result; refuse duplicate writers."""
        tid = _non_empty_id(task_id, "INVALID_TASK_ID")
        writer = self._require_admitted_principal(writer_principal_id)
        digest = _non_empty_id(result_digest, "INVALID_RESULT_DIGEST")

        with self._lock:
            record = self._require_task(tid)
            if record["continuity_state"] == CONTINUITY_TERMINAL_RESULT:
                raise RelayError(409, "HANDOFF_ALREADY_TERMINAL")
            if record["active_writer"] is None or writer != record["active_writer"]:
                raise RelayError(409, "DUPLICATE_WRITER_REFUSED")
            if record["continuity_state"] not in (
                CONTINUITY_PRIMARY_ACTIVE,
                CONTINUITY_HANDED_OFF,
            ):
                raise RelayError(409, "INVALID_CONTINUITY_TRANSITION")

            record["continuity_state"] = CONTINUITY_TERMINAL_RESULT
            record["terminal_result"] = digest
            record["terminal_writer"] = writer
            record["active_writer"] = None
            record["history"].append(
                {
                    "state": CONTINUITY_TERMINAL_RESULT,
                    "actor": writer,
                    "at": float(self._clock()),
                }
            )
            return self._public_record(record)

    def get_task(self, task_id: str) -> dict:
        tid = _non_empty_id(task_id, "INVALID_TASK_ID")
        with self._lock:
            return self._public_record(self._require_task(tid))

    # --- HMAC-SHA256 Snapshot Seal ---

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "contract_version": STAGE5_CONTRACT_VERSION,
                "handoffs": {
                    k: self._public_record(v) for k, v in sorted(self._handoffs.items())
                },
            }

    def seal_snapshot(self, snapshot_data: dict | None = None) -> str:
        data = snapshot_data if snapshot_data is not None else self.snapshot()
        payload = json.dumps(
            {"domain": _STAGE5_SNAPSHOT_DOMAIN, "snapshot": data},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        return hmac.new(
            self._mac_key, payload.encode("ascii"), hashlib.sha256
        ).hexdigest()

    def verify_snapshot(self, expected_mac: str, snapshot_data: dict | None = None) -> None:
        if type(expected_mac) is not str or not expected_mac:
            raise DurableRefused("DURABLE_TAMPER")
        actual = self.seal_snapshot(snapshot_data)
        if not hmac.compare_digest(actual, expected_mac):
            raise DurableRefused("DURABLE_TAMPER")

    # --- Helpers ---

    def _require_admitted_principal(self, principal_id: object) -> str:
        pid = role_name(principal_id)
        if pid in EXCLUDED_PRINCIPALS:
            raise RelayError(403, "PRINCIPAL_EXCLUDED")
        binding = self._registry.get(pid)
        if binding is None:
            raise RelayError(403, "ROLE_NOT_REGISTERED")
        if binding.excluded:
            raise RelayError(403, "PRINCIPAL_EXCLUDED")
        return pid

    def _require_task(self, task_id: str) -> dict:
        record = self._handoffs.get(task_id)
        if record is None:
            raise RelayError(404, "TASK_NOT_FOUND")
        return record

    @staticmethod
    def _public_record(record: dict) -> dict:
        return {
            "task_id": record["task_id"],
            "candidate_id": record["candidate_id"],
            "scope_digest": record["scope_digest"],
            "required_capabilities": list(record["required_capabilities"]),
            "primary_principal_id": record["primary_principal_id"],
            "active_writer": record["active_writer"],
            "alternate_principal_id": record["alternate_principal_id"],
            "continuity_state": record["continuity_state"],
            "block_reason": record["block_reason"],
            "predecessor_state": record["predecessor_state"],
            "predecessor_no_resume": record["predecessor_no_resume"],
            "terminal_result": record["terminal_result"],
            "terminal_writer": record["terminal_writer"],
            "history": [dict(item) for item in record["history"]],
        }
