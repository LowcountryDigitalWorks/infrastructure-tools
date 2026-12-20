"""Unit tests for Stage 2 internal messenger v0 and read-only room projection."""
from __future__ import annotations

import shutil
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path

from durable_mailbox import OPT_IN, STATUS_NOTICE, DurableRefused
from message_board_ui_v0 import POLL_NOTICE, Stage2RoomBoardProjection, MessageBoardUiError
from relay import RelayError
from stage2_messenger import MAX_PAGE_BYTES, Stage2Messenger


class Stage2MessengerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ldw_stage2_"))
        self.secret = b"synthetic-stage2-master-secret-32"
        self.roles = ("gm17", "ir02", "obs01")
        self.now = 1_760_000_000.0
        self.open_boxes: list[Stage2Messenger] = []

    def tearDown(self):
        for box in self.open_boxes:
            box.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _open(self, *, name: str = "s2", roles=None) -> Stage2Messenger:
        box = Stage2Messenger(
            self.secret,
            self.tmp / name,
            opt_in=OPT_IN,
            allowed_roles=self.roles if roles is None else roles,
            clock=lambda: self.now,
        )
        self.open_boxes.append(box)
        return box

    def _assert_code(self, exc_type, code: str, fn):
        with self.assertRaises(exc_type) as ctx:
            fn()
        self.assertEqual(ctx.exception.code, code)

    def test_rooms_threads_cursors_presence_and_restart(self):
        box = self._open()
        # Create persistent group room excluding obs01
        room = box.create_room("gm17", "ops-room", "room", "Synthetic Ops", ("gm17", "ir02"))
        self.assertFalse(room["duplicate"])
        self.assertEqual(room["members"], ["gm17", "ir02"])
        # Idempotent create
        dup = box.create_room("gm17", "ops-room", "room", "Synthetic Ops", ("ir02", "gm17"))
        self.assertTrue(dup["duplicate"])
        # Conflicting create refused
        self._assert_code(
            RelayError, "ROOM_CONFLICT",
            lambda: box.create_room("gm17", "ops-room", "room", "Different", ("gm17", "ir02")),
        )

        # Presence defaults to unknown and never auto-flips on post
        self.assertEqual(box.get_presence("gm17", "ir02")["state"], "unknown")
        m1 = str(uuid.uuid4())
        m2 = str(uuid.uuid4())
        m3 = str(uuid.uuid4())
        r1 = box.post_message("gm17", {
            "message_id": m1, "room_id": "ops-room", "sender": "gm17", "body": "root message"
        })
        self.assertEqual(r1["seq"], 1)
        self.assertEqual(r1["thread_root_id"], m1)
        self.assertEqual(r1["state"], "IN_MAILBOX")
        self.assertEqual(r1["poll_notice"], STATUS_NOTICE)
        self.assertEqual(box.get_presence("gm17", "gm17")["state"], "unknown")

        # Duplicate replay and conflict detection
        r1_dup = box.post_message("gm17", {
            "message_id": m1, "room_id": "ops-room", "sender": "gm17", "body": "root message"
        })
        self.assertTrue(r1_dup["duplicate"])
        self._assert_code(
            RelayError, "MESSAGE_ID_CONFLICT",
            lambda: box.post_message("gm17", {
                "message_id": m1, "room_id": "ops-room", "sender": "gm17", "body": "tampered"
            }),
        )

        # Threaded replies
        r2 = box.post_message("ir02", {
            "message_id": m2, "room_id": "ops-room", "sender": "ir02",
            "body": "first reply", "reply_to": m1,
        })
        self.assertEqual(r2["seq"], 2)
        self.assertEqual(r2["thread_root_id"], m1)
        r3 = box.post_message("gm17", {
            "message_id": m3, "room_id": "ops-room", "sender": "gm17",
            "body": "second reply", "reply_to": m2,
        })
        self.assertEqual(r3["seq"], 3)
        self.assertEqual(r3["thread_root_id"], m1)

        # Non-member isolation (obs01)
        self.assertEqual(box.list_rooms("obs01")["rooms"], [])
        self._assert_code(RelayError, "NOT_ROOM_MEMBER", lambda: box.read_room_page("obs01", "ops-room"))
        self._assert_code(RelayError, "NOT_ROOM_MEMBER", lambda: box.advance_cursor("obs01", "ops-room", 1))
        self._assert_code(
            RelayError, "NOT_ROOM_MEMBER",
            lambda: box.post_message("obs01", {
                "message_id": str(uuid.uuid4()), "room_id": "ops-room",
                "sender": "obs01", "body": "intrude",
            }),
        )

        # Presence update & restart durability
        box.set_presence("ir02", "available")
        self.assertEqual(box.unread_count("ir02", "ops-room")["unread_count"], 3)
        box.advance_cursor("ir02", "ops-room", 1)
        self.assertEqual(box.unread_count("ir02", "ops-room")["unread_count"], 2)
        self._assert_code(RelayError, "CURSOR_ROLLBACK_REFUSED", lambda: box.advance_cursor("ir02", "ops-room", 0))
        self._assert_code(RelayError, "CURSOR_OUT_OF_RANGE", lambda: box.advance_cursor("ir02", "ops-room", 9))
        box.close()

        # Reopen & verify cursor, thread history, and presence survived
        reopened = self._open()
        self.assertEqual(reopened.get_presence("gm17", "ir02")["state"], "available")
        self.assertEqual(reopened.unread_count("ir02", "ops-room")["last_seq"], 1)
        self.assertEqual(reopened.unread_count("ir02", "ops-room")["unread_count"], 2)
        p1 = reopened.read_room_page("ir02", "ops-room", after_seq=0, limit=2)
        self.assertEqual([m["seq"] for m in p1["messages"]], [1, 2])
        self.assertTrue(p1["has_more"])
        p2 = reopened.read_room_page("ir02", "ops-room", after_seq=p1["next_after_seq"], limit=2)
        self.assertEqual([m["seq"] for m in p2["messages"]], [3])
        self.assertFalse(p2["has_more"])
        thread = reopened.read_thread("ir02", "ops-room", m1)
        self.assertEqual([m["message_id"] for m in thread["messages"]], [m1, m2, m3])

    def test_byte_cap_on_read_room_page(self):
        box = self._open(name="cap")
        box.create_room("gm17", "dm-1", "dm_1to1", "DM", ("gm17", "ir02"))
        # Post 15 messages of ~3000 bytes each (~45KB total > 32768 cap)
        body = "x" * 3000
        for _ in range(15):
            box.post_message("gm17", {
                "message_id": str(uuid.uuid4()), "room_id": "dm-1",
                "sender": "gm17", "body": body,
            })
        page = box.read_room_page("ir02", "dm-1", after_seq=0, limit=20)
        self.assertTrue(page["has_more"])
        self.assertLess(len(page["messages"]), 15)
        self.assertGreater(len(page["messages"]), 0)
        # Total JSON payload of messages stays bounded near MAX_PAGE_BYTES
        import json
        total = sum(
            len(json.dumps(m, separators=(",", ":"), ensure_ascii=True).encode("ascii"))
            for m in page["messages"]
        )
        self.assertLessEqual(total, MAX_PAGE_BYTES)

    def test_stage2_board_projection(self):
        box = self._open(name="ui")
        box.create_room("gm17", "proj-room", "room", "Projection", ("gm17", "ir02"))
        root = str(uuid.uuid4())
        box.post_message("gm17", {
            "message_id": root, "room_id": "proj-room",
            "sender": "gm17", "body": "hello stage 2 room",
        })
        proj = Stage2RoomBoardProjection("ir02", box, clock=lambda: self.now + 5)
        summary = proj.list_room_summaries()
        self.assertEqual(summary["wake_authority"], "NONE")
        self.assertEqual(summary["presence"], "unknown")
        self.assertEqual(summary["allowance"], "UNKNOWN")
        self.assertEqual(summary["room_count"], 1)
        self.assertEqual(summary["rooms"][0]["unread_count"], 1)

        rows = proj.read_room_rows("proj-room")
        self.assertEqual(rows["row_count"], 1)
        self.assertEqual(rows["rows"][0]["sender_presence"], "unknown")
        self.assertEqual(rows["rows"][0]["age_seconds"], 5)
        self.assertEqual(rows["rows"][0]["ui_representation"], "IN_MAILBOX")
        self.assertEqual(rows["rows"][0]["poll_notice"], POLL_NOTICE)

        # Ensure non-member projection is denied
        obs_proj = Stage2RoomBoardProjection("obs01", box, clock=lambda: self.now)
        self.assertEqual(obs_proj.list_room_summaries()["room_count"], 0)
        self._assert_code(RelayError, "NOT_ROOM_MEMBER", lambda: obs_proj.read_room_rows("proj-room"))

        # Ensure secret-like text is rejected by sanitizer
        secret_msg = str(uuid.uuid4())
        box.post_message("gm17", {
            "message_id": secret_msg, "room_id": "proj-room",
            "sender": "gm17", "body": "sk-01234567890123456789012345",
        })
        self._assert_code(MessageBoardUiError, "SECRET_LIKE_BODY_REFUSED", lambda: proj.read_room_rows("proj-room"))

    def test_hmac_detects_direct_sqlite_tamper(self):
        box = self._open(name="tamper")
        box.create_room("gm17", "t-room", "room", "Tamper", ("gm17", "ir02"))
        box.set_presence("gm17", "available")
        box.close()

        db_file = self.tmp / "tamper" / "stage2_messenger.sqlite"
        conn = sqlite3.connect(db_file)
        conn.execute("UPDATE presence SET state='unavailable' WHERE principal_id='gm17'")
        conn.commit()
        conn.close()

        self._assert_code(DurableRefused, "DURABLE_TAMPER", lambda: self._open(name="tamper"))


if __name__ == "__main__":
    unittest.main()
