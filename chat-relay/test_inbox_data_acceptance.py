"""Isolated 21-message acceptance fixture for LDW-RELAY-INBOX-DATA-ACCEPTANCE-DEC22.

Covers Issue #207 comment 7957999916 including #408 and #409 addenda across both:
- Standalone loopback HTML (`web_inbox_v0.py`)
- Authenticated hub HTML (`relay_server.py`)
"""
from __future__ import annotations

import hashlib
import json
import re
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

import message_board_ui_v0 as mb_ui
import relay_server
import web_inbox_v0


class _FakeMessenger:
    """Minimal in-memory messenger exposing the 21-message fictional fixture."""

    def __init__(self, room_id: str = "accept-room", *, now: float = 1_760_000_000.0):
        self.room_id = room_id
        self.now = now
        self.messages: list[dict] = []
        self._build_fixture()

    def _build_fixture(self) -> None:
        # Row 1: canonical gemini with NO role name in preview (self row for role="gemini").
        self.messages.append({
            "message_id": "msg-01-parent",
            "room_id": self.room_id,
            "seq": 1,
            "sender": "gemini",
            "reply_to": None,
            "thread_root_id": "msg-01-parent",
            "body": "Alpha status check complete.",
            "created_at": self.now - 300,
        })
        # Row 2: vesper mentioning gemini and replying to msg-01-parent (visible on page 1).
        self.messages.append({
            "message_id": "msg-02-vesper",
            "room_id": self.room_id,
            "seq": 2,
            "sender": "vesper",
            "reply_to": "msg-01-parent",
            "thread_root_id": "msg-01-parent",
            "body": "Following up on gemini review note.",
            "created_at": self.now - 240,
        })
        # Row 3: gemini-helper (lookalike role name).
        self.messages.append({
            "message_id": "msg-03-helper",
            "room_id": self.room_id,
            "seq": 3,
            "sender": "gemini-helper",
            "reply_to": None,
            "thread_root_id": "msg-03-helper",
            "body": "Helper draft ready.",
            "created_at": self.now - 180,
        })
        # Row 4: reply to a parent ID that is NOT on page 1.
        self.messages.append({
            "message_id": "msg-04-orphan-reply",
            "room_id": self.room_id,
            "seq": 4,
            "sender": "vesper",
            "reply_to": "msg-missing-offpage",
            "thread_root_id": "msg-missing-offpage",
            "body": "Orphan reply context check.",
            "created_at": self.now - 120,
        })
        # Rows 5..20: filler messages without the sentinel search term.
        for i in range(5, 21):
            self.messages.append({
                "message_id": f"msg-{i:02d}-filler",
                "room_id": self.room_id,
                "seq": i,
                "sender": "vesper" if i % 2 == 0 else "gemini",
                "reply_to": None,
                "thread_root_id": f"msg-{i:02d}-filler",
                "body": f"Routine note number {i}.",
                "created_at": self.now - (120 - i),
            })
        # Row 21: ONLY message containing the unique search term.
        self.messages.append({
            "message_id": "msg-21-needle",
            "room_id": self.room_id,
            "seq": 21,
            "sender": "vesper",
            "reply_to": None,
            "thread_root_id": "msg-21-needle",
            "body": "Unique sentinel TERM-PAGE-TWO-ONLY lives here.",
            "created_at": self.now - 10,
        })

    def authenticate(self, role: str, token: str) -> None:
        if role == "gemini" and token == "tok-gemini-0123456789abcdef":
            return
        raise web_inbox_v0.RelayError(401, "UNAUTHORIZED")

    def get_presence(self, _actor: str, _target: str) -> dict:
        return {"state": "ONLINE"}

    def list_rooms(self, _actor: str) -> dict:
        return {
            "rooms": [{
                "room_id": self.room_id,
                "room_kind": "GROUP",
                "title": "Acceptance Room",
                "member_count": 3,
                "unread_count": 0,
                "latest_seq": 21,
                "last_seq": 21,
            }]
        }

    def read_room_page(self, _actor: str, room_id: str, *, after_seq: int = 0, limit: int = 20) -> dict:
        assert room_id == self.room_id
        slice_msgs = [m for m in self.messages if m["seq"] > after_seq]
        page = slice_msgs[:limit]
        has_more = len(slice_msgs) > limit
        next_after = page[-1]["seq"] if page else after_seq
        return {
            "messages": page,
            "has_more": has_more,
            "next_after_seq": next_after,
        }


class InboxDataAcceptanceTests(unittest.TestCase):
    def _assert_contract_html(self, fetch_html) -> None:
        # 1. Unfiltered first page: sender_role, (you) cue, explicit relative age, visible reply link, off-page reply fallback.
        status, headers, body = fetch_html("?role=gemini&room_id=accept-room")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'none'", headers.get("Content-Security-Policy", ""))
        self.assertIn("gemini (you)", body)
        self.assertIn("relative age", body)
        self.assertIn("Time / Age", body)
        self.assertIn("newer messages exist", body.lower())
        # Parent visible on page 1 -> #msg-msg-01-parent link resolves to DOM id.
        self.assertIn("id='msg-msg-01-parent'", body)
        self.assertIn("href='#msg-msg-01-parent'", body)
        # Parent outside page 1 -> plain label, NO broken #msg-msg-missing-offpage link.
        self.assertIn("Parent not shown in this view", body)
        self.assertNotIn("href='#msg-msg-missing-offpage'", body)

        # 2. First-page miss for term only in message 21 discloses page-local scope & newer messages.
        status_miss, _, body_miss = fetch_html("?role=gemini&room_id=accept-room&q=TERM-PAGE-TWO-ONLY")
        self.assertEqual(status_miss, 200)
        self.assertIn("No messages matched that filter.", body_miss)
        self.assertIn("page-local filter", body_miss.lower())
        self.assertIn("newer messages exist", body_miss.lower())

        # 3. Exact sender pill (?sender=gemini) selects ONLY canonical gemini (not vesper mentioning gemini, not gemini-helper).
        status_s, _, body_s = fetch_html("?role=gemini&room_id=accept-room&sender=gemini")
        self.assertEqual(status_s, 200)
        self.assertIn("id='msg-msg-01-parent'", body_s)
        self.assertNotIn("id='msg-msg-02-vesper'", body_s)
        self.assertNotIn("id='msg-msg-03-helper'", body_s)
        self.assertIn("gemini (you)", body_s)

        # 4. Ordinary text search (?q=gemini) keeps substring semantics across preview, sender_role, and message_id.
        status_q, _, body_q = fetch_html("?role=gemini&room_id=accept-room&q=gemini")
        self.assertEqual(status_q, 200)
        self.assertIn("id='msg-msg-01-parent'", body_q)
        self.assertIn("id='msg-msg-02-vesper'", body_q)
        self.assertIn("id='msg-msg-03-helper'", body_q)

        # 5. Text filter hiding parent of msg-02-vesper -> "Parent not shown in this view", NO broken #msg-msg-01-parent link.
        status_hide, _, body_hide = fetch_html("?role=gemini&room_id=accept-room&q=Following+up")
        self.assertEqual(status_hide, 200)
        self.assertIn("id='msg-msg-02-vesper'", body_hide)
        self.assertNotIn("id='msg-msg-01-parent'", body_hide)
        self.assertNotIn("href='#msg-msg-01-parent'", body_hide)
        self.assertIn("Parent not shown in this view", body_hide)

        # Zero scripts / read-only posture.
        self.assertIsNone(re.search(r"<script\b", body, re.IGNORECASE))

    def test_standalone_web_inbox_21_message_fixture(self) -> None:
        messenger = _FakeMessenger()
        orig_proj_cls = web_inbox_v0.Stage2RoomBoardProjection

        class _ClockedProjection(orig_proj_cls):
            def __init__(self, role: str, m):
                super().__init__(role, m, clock=lambda: messenger.now)

        web_inbox_v0.Stage2RoomBoardProjection = _ClockedProjection
        try:
            srv = web_inbox_v0.create_loopback_server(
                messenger,
                host="127.0.0.1",
                port=0,
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{srv.server_port}/inbox"

                def fetch(qs: str):
                    req = urllib.request.Request(
                        base + qs,
                        headers={"Authorization": "Bearer tok-gemini-0123456789abcdef"},
                    )
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8")

                self._assert_contract_html(fetch)
            finally:
                srv.shutdown()
                srv.server_close()
        finally:
            web_inbox_v0.Stage2RoomBoardProjection = orig_proj_cls

    def test_authenticated_hub_relay_server_21_message_fixture(self) -> None:
        messenger = _FakeMessenger()
        token = "hub-tok-gemini-0123456789abcdef"
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        binding = relay_server.BearerRoleBinding(
            role="gemini",
            principal_id="gemini",
            token_sha256=digest,
            allowed_rooms=frozenset({"accept-room"}),
        )
        orig_proj_cls = relay_server.Stage2RoomBoardProjection

        class _ClockedProjection(orig_proj_cls):
            def __init__(self, role: str, m):
                super().__init__(role, m, clock=lambda: messenger.now)

        relay_server.Stage2RoomBoardProjection = _ClockedProjection
        try:
            with tempfile.TemporaryDirectory() as tmp:
                app = relay_server.RelayServerApp(
                    messenger=messenger,
                    bindings=(binding,),
                    clock=lambda: messenger.now,
                    local_readonly_inbox=False,
                    store_dir=Path(tmp),
                )
                srv = relay_server.HardenedRelayHTTPServer(("127.0.0.1", 0), app)
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    base = f"http://127.0.0.1:{srv.server_port}/inbox"

                    def fetch(qs: str):
                        req = urllib.request.Request(
                            base + qs,
                            headers={"Authorization": f"Bearer {token}"},
                        )
                        with urllib.request.urlopen(req, timeout=5) as resp:
                            return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8")

                    self._assert_contract_html(fetch)
                finally:
                    srv.shutdown()
                    srv.server_close()
        finally:
            relay_server.Stage2RoomBoardProjection = orig_proj_cls


if __name__ == "__main__":
    unittest.main()
