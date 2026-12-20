"""Unit tests for loopback-only web_inbox_v0."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from relay import RelayError
from stage2_messenger import OPT_IN as STAGE2_OPT_IN, Stage2Messenger
from web_inbox_v0 import assert_loopback_host, create_loopback_server, render_inbox_html


class WebInboxV0Tests(unittest.TestCase):
    def test_refuses_non_loopback_bind(self) -> None:
        with self.assertRaises(RelayError) as ctx:
            assert_loopback_host("0.0.0.0")
        self.assertEqual(ctx.exception.code, "NON_LOCAL_BIND_REFUSED")
        self.assertEqual(assert_loopback_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(assert_loopback_host("localhost"), "localhost")

    def test_html_xss_escaped_and_no_external_assets(self) -> None:
        html_doc = render_inbox_html(
            role="gemini",
            rooms=[{"room_id": "room-1", "title": "<script>alert(1)</script>", "unread_count": 2, "room_kind": "group"}],
            selected_room="room-1",
            room_rows=[{"message_id": "m1", "sender": "codex", "preview": "<img src=x onerror=alert(1)>"}],
            presence={"state": "ONLINE"},
        )
        self.assertNotIn("<script>", html_doc)
        self.assertNotIn("<img ", html_doc)
        self.assertIn("&lt;script&gt;", html_doc)
        self.assertNotIn("http://", html_doc)
        self.assertNotIn("https://", html_doc)

    def test_loopback_server_auth_csp_and_rooms_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jdir = Path(tmp) / "journal"
            jdir.mkdir(mode=0o700)
            messenger = Stage2Messenger(
                b"synthetic-web-inbox-secret-000001",
                jdir,
                opt_in=STAGE2_OPT_IN,
                allowed_roles=("codex", "gemini"),
            )
            try:
                messenger.create_room("codex", "ops-room", "room", "Ops Room", ["codex", "gemini"])
                messenger.post_message(
                    "codex",
                    {
                        "message_id": "22222222-2222-4222-8222-222222222222",
                        "room_id": "ops-room",
                        "sender": "codex",
                        "body": "synthetic <hello> payload",
                    },
                )
                server = create_loopback_server(messenger, host="127.0.0.1", port=0)
                port = server.server_address[1]
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    base = f"http://127.0.0.1:{port}"
                    with urllib.request.urlopen(f"{base}/api/health", timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        self.assertIn("default-src 'none'", resp.headers.get("Content-Security-Policy", ""))
                        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                        health = json.loads(resp.read().decode("utf-8"))
                        self.assertEqual(health["wake_authority"], "NONE")

                    with self.assertRaises(urllib.error.HTTPError) as err:
                        urllib.request.urlopen(f"{base}/api/rooms?role=gemini", timeout=5)
                    self.assertEqual(err.exception.code, 401)
                    err.exception.close()

                    token = messenger.token_for_role("gemini")
                    req = urllib.request.Request(
                        f"{base}/api/rooms?role=gemini",
                        headers={"Authorization": f"Bearer {token}"},
                    )
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        etag = resp.headers.get("ETag")
                        self.assertIsNotNone(etag)
                        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
                        self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
                        self.assertEqual(resp.headers.get("Cross-Origin-Resource-Policy"), "same-origin")
                        data = json.loads(resp.read().decode("utf-8"))
                        self.assertEqual(data["allowance"], "UNKNOWN")
                        self.assertEqual(len(data["rooms"]), 1)
                        self.assertEqual(data["rooms"][0]["room_id"], "ops-room")

                    # Conditional poll with matching ETag returns 304 Not Modified
                    req_304 = urllib.request.Request(
                        f"{base}/api/rooms?role=gemini",
                        headers={"Authorization": f"Bearer {token}", "If-None-Match": etag},
                    )
                    with self.assertRaises(urllib.error.HTTPError) as err304:
                        urllib.request.urlopen(req_304, timeout=5)
                    self.assertEqual(err304.exception.code, 304)
                    self.assertEqual(err304.exception.headers.get("ETag"), etag)
                    err304.exception.close()

                    req_html = urllib.request.Request(
                        f"{base}/?role=gemini&room_id=ops-room",
                        headers={"Authorization": f"Bearer {token}"},
                    )
                    with urllib.request.urlopen(req_html, timeout=5) as resp:
                        page = resp.read().decode("utf-8")
                        self.assertIn("&lt;hello&gt;", page)
                        self.assertNotIn("<hello>", page)
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=5)
            finally:
                messenger.close()


if __name__ == "__main__":
    unittest.main()
