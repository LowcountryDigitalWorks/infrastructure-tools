"""Bounded dead-letter / retry-cap queue for failed poll deliveries.

Zero external dependencies. Enforces:
- Hard retry cap (`max_retries`) before moving an item to DEAD_LETTERED.
- No blind automatic retries: replay requires explicit manual/owner approval
  (`approve_manual_replay`).
- Bounded capacity (`max_items`) failing closed with 429 DEAD_LETTER_FULL.
- Keyed HMAC-SHA256 snapshot seal (fail-closed DURABLE_TAMPER).
"""
from __future__ import annotations

import time
from threading import RLock

from relay import RelayError
from relay_common import (
    assert_no_secret_markers,
    derive_mac_key,
    non_empty_id,
    seal_snapshot,
    verify_snapshot,
)

DEAD_LETTER_SCHEMA = "v1"
_DLQ_KEY_DOMAIN = b"LDW/chat-relay/dlq/v1/key"
_DLQ_SNAPSHOT_DOMAIN = "LDW/chat-relay/dlq/v1/snapshot"

DLQ_STATE_RETRY_WAIT = "RETRY_WAIT"
DLQ_STATE_DEAD_LETTERED = "DEAD_LETTERED"
DLQ_STATE_REPLAY_APPROVED = "REPLAY_APPROVED"
DLQ_STATE_RESOLVED = "RESOLVED"

DEFAULT_MAX_RETRIES = 3
DEFAULT_MAX_ITEMS = 256


class DeadLetterQueue:
    """HMAC-sealed bounded dead-letter queue with explicit owner replay gate."""

    def __init__(
        self,
        *,
        max_retries: int = DEFAULT_MAX_RETRIES,
        max_items: int = DEFAULT_MAX_ITEMS,
        master_secret: bytes | None = None,
        clock=None,
    ):
        if type(max_retries) is not int or not 1 <= max_retries <= 20:
            raise RelayError(400, "INVALID_MAX_RETRIES")
        if type(max_items) is not int or not 1 <= max_items <= 4096:
            raise RelayError(400, "INVALID_MAX_ITEMS")
        self._max_retries = max_retries
        self._max_items = max_items
        secret = master_secret if master_secret is not None else b"ldw-dlq-v1-default-key"
        self._mac_key = derive_mac_key(secret, _DLQ_KEY_DOMAIN)
        self._clock = clock if clock is not None else time.time
        self._lock = RLock()
        self._items: dict[str, dict] = {}

    def record_failure(
        self,
        message_id: str,
        target_principal_id: str,
        reason: str,
    ) -> dict:
        """Record a delivery failure / UNKNOWN_TIMEOUT; dead-letter at retry cap."""
        mid = non_empty_id(message_id, "INVALID_MESSAGE_ID")
        target = non_empty_id(target_principal_id, "INVALID_TARGET_ID")
        if type(reason) is not str or not reason.strip():
            raise RelayError(400, "INVALID_FAILURE_REASON")
        clean_reason = reason.strip()[:200]
        assert_no_secret_markers(clean_reason)

        with self._lock:
            now = float(self._clock())
            entry = self._items.get(mid)
            if entry is None:
                if len(self._items) >= self._max_items:
                    raise RelayError(429, "DEAD_LETTER_FULL")
                state = DLQ_STATE_DEAD_LETTERED if self._max_retries == 1 else DLQ_STATE_RETRY_WAIT
                entry = {
                    "message_id": mid,
                    "target_principal_id": target,
                    "attempts": 1,
                    "max_retries": self._max_retries,
                    "state": state,
                    "last_reason": clean_reason,
                    "owner_replay_approver": None,
                    "updated_at": now,
                }
                self._items[mid] = entry
                return dict(entry)

            if entry["state"] == DLQ_STATE_RESOLVED:
                raise RelayError(409, "DEAD_LETTER_RESOLVED")
            if entry["state"] == DLQ_STATE_DEAD_LETTERED:
                raise RelayError(409, "DEAD_LETTER_RETRY_EXHAUSTED")

            entry["attempts"] += 1
            entry["last_reason"] = clean_reason
            entry["updated_at"] = now
            if entry["attempts"] >= entry["max_retries"]:
                entry["state"] = DLQ_STATE_DEAD_LETTERED
            else:
                entry["state"] = DLQ_STATE_RETRY_WAIT
            return dict(entry)

    def approve_manual_replay(
        self, message_id: str, owner_approver: str, *, note: str = ""
    ) -> dict:
        """Explicit manual/owner replay gate for a DEAD_LETTERED item."""
        mid = non_empty_id(message_id, "INVALID_MESSAGE_ID")
        approver = non_empty_id(owner_approver, "INVALID_APPROVER")
        assert_no_secret_markers(note)

        with self._lock:
            entry = self._require_item(mid)
            if entry["state"] != DLQ_STATE_DEAD_LETTERED:
                raise RelayError(409, "MANUAL_REPLAY_NOT_ALLOWED")
            entry["state"] = DLQ_STATE_REPLAY_APPROVED
            entry["owner_replay_approver"] = approver
            if note.strip():
                entry["last_reason"] = note.strip()[:200]
            entry["updated_at"] = float(self._clock())
            return dict(entry)

    def mark_resolved(self, message_id: str, resolution_note: str) -> dict:
        mid = non_empty_id(message_id, "INVALID_MESSAGE_ID")
        if type(resolution_note) is not str or not resolution_note.strip():
            raise RelayError(400, "INVALID_RESOLUTION_NOTE")
        assert_no_secret_markers(resolution_note)

        with self._lock:
            entry = self._require_item(mid)
            entry["state"] = DLQ_STATE_RESOLVED
            entry["last_reason"] = resolution_note.strip()[:200]
            entry["updated_at"] = float(self._clock())
            return dict(entry)

    def get_item(self, message_id: str) -> dict:
        mid = non_empty_id(message_id, "INVALID_MESSAGE_ID")
        with self._lock:
            return dict(self._require_item(mid))

    def counts(self) -> dict[str, int]:
        with self._lock:
            summary = {
                "total": len(self._items),
                DLQ_STATE_RETRY_WAIT: 0,
                DLQ_STATE_DEAD_LETTERED: 0,
                DLQ_STATE_REPLAY_APPROVED: 0,
                DLQ_STATE_RESOLVED: 0,
            }
            for item in self._items.values():
                summary[item["state"]] = summary.get(item["state"], 0) + 1
            return summary

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "schema": DEAD_LETTER_SCHEMA,
                "max_retries": self._max_retries,
                "max_items": self._max_items,
                "items": {k: dict(v) for k, v in sorted(self._items.items())},
            }

    def seal_snapshot(self, snapshot_data: dict | None = None) -> str:
        data = snapshot_data if snapshot_data is not None else self.snapshot()
        return seal_snapshot(self._mac_key, _DLQ_SNAPSHOT_DOMAIN, data)

    def verify_snapshot(self, expected_mac: str, snapshot_data: dict | None = None) -> None:
        data = snapshot_data if snapshot_data is not None else self.snapshot()
        verify_snapshot(self._mac_key, _DLQ_SNAPSHOT_DOMAIN, expected_mac, data)

    def _require_item(self, message_id: str) -> dict:
        entry = self._items.get(message_id)
        if entry is None:
            raise RelayError(404, "DEAD_LETTER_NOT_FOUND")
        return entry
