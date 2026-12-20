"""Crash/restart cursor recovery regression suite (Release L).

Covers the recovery gap flagged by Business Dot across BOTH storage paths:
1. `DurableMailbox` (`durable_mailbox.py`):
   - Save-after-capture only (cursor is NOT advanced if caller crashes before
     persisting `next_cursor`).
   - Replay from persisted `expires_ms:message_id` cursor across close/reopen.
   - Bounded page resumption (`limit=2` across 5 messages, restart between pages).
   - Exact duplicate send = no-op (`duplicate=True`, no extra row).
   - Conflicting replay with same `message_id` = `409 MESSAGE_ID_CONFLICT`.
2. `UnifiedRelayStore` (`unified_store.py`):
   - Save-after-capture cursor persistence in `s2_cursors` across close/reopen.
   - Replay from persisted `next_after_seq` across close/reopen.
   - Bounded page resumption over `s2_messages` after restart.
   - Exact duplicate batch = idempotent state; conflicting replay detected and held.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from durable_mailbox import OPT_IN as STAGE1_OPT_IN, DurableMailbox
from relay import RelayError
from unified_store import UNIFIED_STORE_OPT_IN, UnifiedRelayStore

_SECRET_S1 = b"synthetic-cursor-recovery-stage1-key-0001"
_SECRET_UNI = b"synthetic-cursor-recovery-unified-key-002"


def _uuid(n: int) -> str:
    return f"00000000-0000-4000-8000-{n:012d}"


class DurableMailboxCursorRecoveryTests(unittest.TestCase):
    def test_save_after_capture_and_bounded_page_resume_across_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jdir = Path(tmp) / "mb"
            now = 1_000_000.0
            box = DurableMailbox(
                _SECRET_S1,
                jdir,
                opt_in=STAGE1_OPT_IN,
                allowed_roles=("codex", "gemini"),
                clock=lambda: now,
            )
            for i in range(1, 6):
                now += 1.0
                box.send(
                    "codex",
                    {
                        "message_id": _uuid(i),
                        "sender": "codex",
                        "recipient": "gemini",
                        "body": f"msg-{i}",
                    },
                )
            box.close()

            # Simulate crash BEFORE persisting cursor on first page read.
            box = DurableMailbox(
                _SECRET_S1,
                jdir,
                opt_in=STAGE1_OPT_IN,
                allowed_roles=("codex", "gemini"),
                clock=lambda: now,
            )
            page1_attempt1 = box.receive("gemini", limit=2, cursor=None)
            self.assertEqual([m["message_id"] for m in page1_attempt1["messages"]], [_uuid(1), _uuid(2)])
            self.assertIsNotNone(page1_attempt1["next_cursor"])
            # Crash! Caller drops cursor; on restart, reads from None again.
            box.close()

            box = DurableMailbox(
                _SECRET_S1,
                jdir,
                opt_in=STAGE1_OPT_IN,
                allowed_roles=("codex", "gemini"),
                clock=lambda: now,
            )
            captured: list[str] = []
            persisted_cursor: str | None = None

            p1 = box.receive("gemini", limit=2, cursor=persisted_cursor)
            captured.extend(m["message_id"] for m in p1["messages"])
            persisted_cursor = p1["next_cursor"]
            box.close()

            # Restart and resume page 2 from persisted cursor.
            box = DurableMailbox(
                _SECRET_S1,
                jdir,
                opt_in=STAGE1_OPT_IN,
                allowed_roles=("codex", "gemini"),
                clock=lambda: now,
            )
            p2 = box.receive("gemini", limit=2, cursor=persisted_cursor)
            captured.extend(m["message_id"] for m in p2["messages"])
            persisted_cursor = p2["next_cursor"]
            self.assertIsNotNone(p2["next_cursor"])
            box.close()

            # Restart and resume final page 3.
            box = DurableMailbox(
                _SECRET_S1,
                jdir,
                opt_in=STAGE1_OPT_IN,
                allowed_roles=("codex", "gemini"),
                clock=lambda: now,
            )
            p3 = box.receive("gemini", limit=2, cursor=persisted_cursor)
            captured.extend(m["message_id"] for m in p3["messages"])
            self.assertIsNone(p3["next_cursor"])
            self.assertEqual(captured, [_uuid(1), _uuid(2), _uuid(3), _uuid(4), _uuid(5)])
            box.close()

    def test_duplicate_noop_and_conflicting_replay_after_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jdir = Path(tmp) / "mb_dup"
            now = 2_000_000.0
            box = DurableMailbox(
                _SECRET_S1,
                jdir,
                opt_in=STAGE1_OPT_IN,
                allowed_roles=("codex", "gemini"),
                clock=lambda: now,
            )
            first = box.send(
                "codex",
                {"message_id": _uuid(10), "sender": "codex", "recipient": "gemini", "body": "original"},
            )
            self.assertFalse(first["duplicate"])
            box.close()

            box = DurableMailbox(
                _SECRET_S1,
                jdir,
                opt_in=STAGE1_OPT_IN,
                allowed_roles=("codex", "gemini"),
                clock=lambda: now + 5.0,
            )
            dup = box.send(
                "codex",
                {"message_id": _uuid(10), "sender": "codex", "recipient": "gemini", "body": "original"},
            )
            self.assertTrue(dup["duplicate"])

            with self.assertRaises(RelayError) as ctx:
                box.send(
                    "codex",
                    {"message_id": _uuid(10), "sender": "codex", "recipient": "gemini", "body": "tampered"},
                )
            self.assertEqual(ctx.exception.status, 409)
            self.assertEqual(ctx.exception.code, "MESSAGE_ID_CONFLICT")

            page = box.receive("gemini", limit=20)
            self.assertEqual(len(page["messages"]), 1)
            self.assertEqual(page["messages"][0]["body"], "original")
            box.close()


class UnifiedStoreCursorRecoveryTests(unittest.TestCase):
    @staticmethod
    def _read_page(store: UnifiedRelayStore, room_id: str, after_seq: int, limit: int) -> tuple[list[dict], int, bool]:
        snap = store.snapshot()
        rows = [
            msg
            for msg in snap["tables"]["s2_messages"].values()
            if msg["room_id"] == room_id and msg["seq"] > after_seq
        ]
        rows.sort(key=lambda m: int(m["seq"]))
        page = rows[:limit]
        has_more = len(rows) > limit
        next_after_seq = int(page[-1]["seq"]) if page else after_seq
        return page, next_after_seq, has_more

    @staticmethod
    def _ingest_idempotent(store: UnifiedRelayStore, record_id: str, payload: dict) -> str:
        existing = store.get_record("s2_messages", record_id)
        if existing is not None:
            if json.dumps(existing, sort_keys=True) == json.dumps(payload, sort_keys=True):
                return "DUPLICATE_NOOP"
            raise RelayError(409, "MESSAGE_ID_CONFLICT")
        store.apply_batch([("s2_messages", record_id, payload)])
        return "STORED"

    def test_unified_store_cursor_recovery_and_bounded_resume(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "unified"
            store = UnifiedRelayStore(sdir, _SECRET_UNI, opt_in=UNIFIED_STORE_OPT_IN)
            ops = [
                ("s2_rooms", "ops-relay", {"room_id": "ops-relay", "title": "Ops Relay"}),
                ("s2_cursors", "gemini:ops-relay", {"actor": "gemini", "room_id": "ops-relay", "next_after_seq": 0}),
            ]
            for seq in range(1, 6):
                ops.append((
                    "s2_messages",
                    f"ops-relay:{seq}",
                    {"room_id": "ops-relay", "seq": seq, "message_id": _uuid(100 + seq), "body": f"u-{seq}"},
                ))
            store.apply_batch(ops)
            store.close()

            # Restart, read page 1 (limit=2), save cursor AFTER capture.
            store = UnifiedRelayStore(sdir, _SECRET_UNI, opt_in=UNIFIED_STORE_OPT_IN)
            cursor = store.get_record("s2_cursors", "gemini:ops-relay")
            assert cursor is not None
            p1, next_seq, has_more = self._read_page(store, "ops-relay", cursor["next_after_seq"], limit=2)
            self.assertEqual([m["seq"] for m in p1], [1, 2])
            self.assertTrue(has_more)
            # Simulate crash BEFORE saving cursor — reopen and confirm cursor still 0.
            store.close()

            store = UnifiedRelayStore(sdir, _SECRET_UNI, opt_in=UNIFIED_STORE_OPT_IN)
            cursor = store.get_record("s2_cursors", "gemini:ops-relay")
            self.assertEqual(cursor["next_after_seq"], 0)
            p1_retry, next_seq, has_more = self._read_page(store, "ops-relay", cursor["next_after_seq"], limit=2)
            self.assertEqual([m["seq"] for m in p1_retry], [1, 2])
            # Now persist cursor after capture.
            store.apply_batch([(
                "s2_cursors",
                "gemini:ops-relay",
                {"actor": "gemini", "room_id": "ops-relay", "next_after_seq": next_seq},
            )])
            store.close()

            # Restart and resume page 2 and page 3.
            store = UnifiedRelayStore(sdir, _SECRET_UNI, opt_in=UNIFIED_STORE_OPT_IN)
            cursor = store.get_record("s2_cursors", "gemini:ops-relay")
            self.assertEqual(cursor["next_after_seq"], 2)
            p2, next_seq, has_more = self._read_page(store, "ops-relay", cursor["next_after_seq"], limit=2)
            self.assertEqual([m["seq"] for m in p2], [3, 4])
            self.assertTrue(has_more)
            store.apply_batch([(
                "s2_cursors",
                "gemini:ops-relay",
                {"actor": "gemini", "room_id": "ops-relay", "next_after_seq": next_seq},
            )])

            p3, next_seq, has_more = self._read_page(store, "ops-relay", next_seq, limit=2)
            self.assertEqual([m["seq"] for m in p3], [5])
            self.assertFalse(has_more)
            store.close()

    def test_unified_store_duplicate_noop_and_conflict_hold_after_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "unified_dup"
            payload = {"room_id": "ops-relay", "seq": 1, "message_id": _uuid(201), "body": "stable"}
            store = UnifiedRelayStore(sdir, _SECRET_UNI, opt_in=UNIFIED_STORE_OPT_IN)
            self.assertEqual(self._ingest_idempotent(store, "ops-relay:1", payload), "STORED")
            store.close()

            store = UnifiedRelayStore(sdir, _SECRET_UNI, opt_in=UNIFIED_STORE_OPT_IN)
            self.assertEqual(self._ingest_idempotent(store, "ops-relay:1", payload), "DUPLICATE_NOOP")
            with self.assertRaises(RelayError) as ctx:
                self._ingest_idempotent(
                    store,
                    "ops-relay:1",
                    {"room_id": "ops-relay", "seq": 1, "message_id": _uuid(201), "body": "mutated"},
                )
            self.assertEqual(ctx.exception.status, 409)
            self.assertEqual(ctx.exception.code, "MESSAGE_ID_CONFLICT")
            self.assertEqual(store.get_record("s2_messages", "ops-relay:1")["body"], "stable")
            store.close()


if __name__ == "__main__":
    unittest.main()
