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
from web_inbox_v0 import (
    assert_loopback_host,
    create_loopback_server,
    format_utc_timestamp,
    render_inbox_html,
    render_status_html,
)


class WebInboxV0Tests(unittest.TestCase):
    def test_refuses_non_loopback_bind(self) -> None:
        with self.assertRaises(RelayError) as ctx:
            assert_loopback_host("0.0.0.0")
        self.assertEqual(ctx.exception.code, "NON_LOCAL_BIND_REFUSED")
        self.assertEqual(assert_loopback_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(assert_loopback_host("localhost"), "localhost")

    def test_format_utc_timestamp(self) -> None:
        self.assertEqual(format_utc_timestamp(None), "—")
        self.assertEqual(format_utc_timestamp(1700000000), "2023-11-14 22:13:20Z")
        self.assertEqual(format_utc_timestamp(1700000000000), "2023-11-14 22:13:20Z")

    def test_html_xss_escaped_accessible_and_no_external_assets(self) -> None:
        html_doc = render_inbox_html(
            role="gemini",
            rooms=[
                {
                    "room_id": "room-1",
                    "title": "<script>alert(1)</script>",
                    "unread_count": 2,
                    "room_kind": "group",
                }
            ],
            selected_room="room-1",
            room_rows=[
                {
                    "message_id": "m1",
                    "sender": "codex",
                    "preview": "<img src=x onerror=alert(1)>",
                    "created_at": 1700000000,
                }
            ],
            presence={"state": "ONLINE"},
        )
        self.assertNotIn("<script>", html_doc)
        self.assertNotIn("<img ", html_doc)
        self.assertIn("&lt;script&gt;", html_doc)
        self.assertNotIn("http://", html_doc)
        self.assertNotIn("https://", html_doc)
        # WCAG 2.2 landmarks & zero-JS navigation
        self.assertIn("class='skip-link' href='#main'", html_doc)
        self.assertIn("<main id='main' tabindex='-1'>", html_doc)
        self.assertIn("aria-current='page'", html_doc)
        self.assertIn("role='status'", html_doc)
        self.assertIn("id-chip", html_doc)
        self.assertIn("2023-11-14 22:13:20Z", html_doc)
        self.assertIn("Total unread: 2", html_doc)

    def test_render_status_html_escaped(self) -> None:
        doc = render_status_html(
            {
                "ok": False,
                "status": "DEGRADED",
                "correlation_id": "corr-123",
                "generated_at": 1700000000,
                "wake_authority": "NONE",
                "standing_listener_started": False,
                "doctor": {
                    "loaded_modules": 25,
                    "total_modules": 26,
                    "registry_bindings": 8,
                    "poll_only_ok": True,
                    "wake_none_ok": True,
                    "warnings": ["<bad>warning"],
                },
                "config": {"ok": False, "error": "invalid <key>"},
            }
        )
        self.assertIn("DEGRADED", doc)
        self.assertIn("&lt;bad&gt;warning", doc)
        self.assertIn("invalid &lt;key&gt;", doc)
        self.assertNotIn("<script>", doc)

    def test_loopback_server_auth_csp_status_and_rooms_api(self) -> None:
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

                    with urllib.request.urlopen(f"{base}/status", timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        self.assertIn("default-src 'none'", resp.headers.get("Content-Security-Policy", ""))
                        status_page = resp.read().decode("utf-8")
                        self.assertIn("READY_READ_ONLY", status_page)
                        self.assertIn("aria-current='page'", status_page)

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
                        self.assertIn("href='/?role=gemini&amp;room_id=ops-room'", page)
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=5)
            finally:
                messenger.close()


    def test_print_css_status_quick_links_and_empty_state(self) -> None:
        import web_inbox_v0
        page = web_inbox_v0.render_inbox_html(role="gm-dot", rooms=[])
        self.assertIn("@media print", page)
        self.assertIn("No rooms available yet for this role.", page)

        status_page = web_inbox_v0.render_status_html(
            {
                "ok": True,
                "status": "READY_READ_ONLY",
                "correlation_id": "abc123",
                "generated_at": 1700000000,
                "wake_authority": "NONE",
                "standing_listener_started": False,
                "doctor": {
                    "loaded_modules": 26,
                    "total_modules": 26,
                    "registry_bindings": 8,
                    "poll_only_ok": True,
                    "wake_none_ok": True,
                    "warnings": [],
                },
                "config": {"ok": True},
            }
        )
        self.assertIn("quick-links", status_page)
        self.assertIn("Back to Inbox", status_page)
        self.assertIn("/api/health", status_page)


    def test_reflow_css_error_html_and_missing_room_404(self) -> None:
        import web_inbox_v0
        from contextlib import redirect_stderr
        from io import StringIO

        err_page = web_inbox_v0.render_error_html(
            code="NOT_FOUND",
            message="Room '<missing>' not found.",
            role="gemini",
        )
        self.assertIn("role='alert'", err_page)
        self.assertIn("&lt;missing&gt;", err_page)
        self.assertIn("overflow-wrap:anywhere", err_page)
        self.assertIn("font-variant-numeric:tabular-nums", err_page)
        self.assertIn("Return to Inbox", err_page)

        # CLI exits 2 cleanly on non-loopback host
        stderr_buf = StringIO()
        with redirect_stderr(stderr_buf):
            code = web_inbox_v0.main(["--host", "0.0.0.0", "--journal-dir", "/tmp/unused"])
        self.assertEqual(code, 2)
        self.assertIn("NON_LOCAL_BIND_REFUSED", stderr_buf.getvalue())

        # Live server returns clean 404 HTML with CSP for nonexistent room_id
        with tempfile.TemporaryDirectory() as tmp:
            jdir = Path(tmp) / "journal"
            jdir.mkdir(mode=0o700)
            messenger = Stage2Messenger(
                b"synthetic-web-inbox-secret-000002",
                jdir,
                opt_in=STAGE2_OPT_IN,
                allowed_roles=("codex", "gemini"),
            )
            try:
                server = create_loopback_server(messenger, host="127.0.0.1", port=0)
                port = server.server_address[1]
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    token = messenger.token_for_role("gemini")
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/?role=gemini&room_id=does-not-exist",
                        headers={"Authorization": f"Bearer {token}"},
                    )
                    with self.assertRaises(urllib.error.HTTPError) as err:
                        urllib.request.urlopen(req, timeout=5)
                    self.assertEqual(err.exception.code, 404)
                    self.assertIn("default-src 'none'", err.exception.headers.get("Content-Security-Policy", ""))
                    body = err.exception.read().decode("utf-8")
                    self.assertIn("role='alert'", body)
                    self.assertIn("Return to Inbox", body)
                    err.exception.close()
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=5)
            finally:
                messenger.close()

        status_page = web_inbox_v0.render_status_html(
            {
                "ok": True,
                "status": "READY_READ_ONLY",
                "correlation_id": "abc123",
                "generated_at": 1700000000,
                "wake_authority": "NONE",
                "standing_listener_started": False,
                "doctor": {
                    "loaded_modules": 27,
                    "total_modules": 27,
                    "registry_bindings": 8,
                    "poll_only_ok": True,
                    "wake_none_ok": True,
                    "warnings": [],
                },
                "config": {"ok": True},
            }
        )
        self.assertIn("/api/rooms?role=", status_page)

    def test_status_preserves_safe_role_and_health_supports_etag_304(self) -> None:
        import web_inbox_v0

        rendered = web_inbox_v0.render_status_html(
            {
                "ok": True,
                "status": "READY_READ_ONLY",
                "correlation_id": "abc123",
                "generated_at": 1700000000,
                "wake_authority": "NONE",
                "standing_listener_started": False,
                "doctor": {
                    "loaded_modules": 27,
                    "total_modules": 27,
                    "registry_bindings": 8,
                    "poll_only_ok": True,
                    "wake_none_ok": True,
                    "warnings": [],
                },
                "config": {"ok": True},
            },
            role="gemini",
        )
        self.assertIn("href='/?role=gemini'", rendered)
        self.assertIn("href='/status?role=gemini'", rendered)

        unsafe = web_inbox_v0.render_status_html(
            {"ok": True, "status": "READY_READ_ONLY", "doctor": {}, "config": {"ok": True}},
            role="bad<script>",
        )
        self.assertNotIn("bad<script>", unsafe)
        self.assertIn("href='/'", unsafe)

        with tempfile.TemporaryDirectory() as tmp:
            jdir = Path(tmp) / "journal"
            jdir.mkdir(mode=0o700)
            messenger = Stage2Messenger(
                b"synthetic-web-inbox-secret-000003",
                jdir,
                opt_in=STAGE2_OPT_IN,
                allowed_roles=("codex", "gemini"),
            )
            try:
                server = create_loopback_server(messenger, host="127.0.0.1", port=0)
                port = server.server_address[1]
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/api/health", timeout=5
                    ) as resp:
                        self.assertEqual(resp.status, 200)
                        etag = resp.headers.get("ETag")
                        self.assertTrue(etag)
                    req_304 = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/health",
                        headers={"If-None-Match": etag},
                    )
                    with self.assertRaises(urllib.error.HTTPError) as err:
                        urllib.request.urlopen(req_304, timeout=5)
                    self.assertEqual(err.exception.code, 304)
                    err.exception.close()

                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/status?role=gemini", timeout=5
                    ) as sresp:
                        self.assertEqual(sresp.status, 200)
                        sbody = sresp.read().decode("utf-8")
                        self.assertIn("href='/?role=gemini'", sbody)
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=5)
            finally:
                messenger.close()



class TestWebInboxSearchFilter(unittest.TestCase):
    def test_search_query_filters_case_insensitive_and_escapes_html(self) -> None:
        from web_inbox_v0 import MAX_SEARCH_QUERY_LEN, filter_room_rows, normalize_search_query, render_inbox_html

        self.assertIsNone(normalize_search_query(None))
        self.assertIsNone(normalize_search_query("   "))
        self.assertEqual(normalize_search_query("  Hello   World "), "Hello World")
        self.assertEqual(len(normalize_search_query("a" * 300) or ""), MAX_SEARCH_QUERY_LEN)

        rows = [
            {"message_id": "m1", "sender": "gm-dot", "preview": "Deploy approved", "created_at": 1700000000},
            {"message_id": "m2", "sender": "gemini", "preview": "Smoke check pending", "created_at": 1700000060},
        ]
        self.assertEqual(len(filter_room_rows(rows, "DEPLOY")), 1)
        self.assertEqual(filter_room_rows(rows, "gemini")[0]["message_id"], "m2")
        self.assertEqual(filter_room_rows(rows, None), rows)

        html_out = render_inbox_html(
            role="gm-dot",
            rooms=[{"room_id": "pilot-room", "title": "Pilot", "unread_count": 1, "room_kind": "room"}],
            selected_room="pilot-room",
            room_rows=rows,
            search_query="DEPLOY",
        )
        self.assertIn("Showing 1 match for", html_out)
        self.assertIn("<mark class='search-hit'>Deploy</mark> approved", html_out)
        self.assertNotIn("Smoke check pending", html_out)
        self.assertIn(">Clear</a>", html_out)
        self.assertNotIn("<form", html_out.lower())

        xss_html = render_inbox_html(
            role="gm-dot",
            rooms=[{"room_id": "pilot-room", "title": "Pilot", "unread_count": 0, "room_kind": "room"}],
            selected_room="pilot-room",
            room_rows=rows,
            search_query="<script>alert(1)</script>",
        )
        self.assertNotIn("<script>alert(1)</script>", xss_html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", xss_html)
        self.assertIn("No messages matched that filter.", xss_html)


class TestWebInboxMainCleanup(unittest.TestCase):
    def test_main_closes_messenger_when_bind_fails(self) -> None:
        import os
        from unittest.mock import MagicMock, patch
        import web_inbox_v0

        fake_messenger = MagicMock()
        with patch.dict(os.environ, {"RELAY_MASTER_SECRET": "synthetic-secret-32-bytes-minimum!"}),              patch.object(web_inbox_v0, "Stage2Messenger", return_value=fake_messenger),              patch.object(web_inbox_v0, "create_loopback_server", side_effect=OSError("port in use")):
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(OSError):
                    web_inbox_v0.main(["--host", "127.0.0.1", "--port", "8765", "--journal-dir", tmp])
        fake_messenger.close.assert_called_once()



class TestWebInboxUxStewardPass5(unittest.TestCase):
    def test_zinc_indigo_tokens_disclosure_unread_labels_and_mobile_reflow(self) -> None:
        html_doc = render_inbox_html(
            role="gemini",
            rooms=[
                {"room_id": "ops", "title": "Ops", "unread_count": 3, "room_kind": "room"},
                {"room_id": "quiet", "title": "Quiet", "unread_count": 0, "room_kind": "dm"},
            ],
            selected_room="quiet",
            room_rows=[],
            presence={"state": "ONLINE"},
        )
        # Neutral zinc surfaces + single indigo accent (no Tidal brand leak)
        self.assertIn("--bg:#fafafa", html_doc)
        self.assertIn("--card:#18181b", html_doc)
        self.assertIn("--focus:#4f46e5", html_doc)
        self.assertIn("--focus:#818cf8", html_doc)
        # Native zero-JS diagnostics disclosure
        self.assertIn("<details class='diag'>", html_doc)
        self.assertIn("<summary>Diagnostics &amp; delivery guarantees</summary>", html_doc)
        # Text labels alongside status color
        self.assertIn("Unread: 3", html_doc)
        self.assertIn("All caught up (0)", html_doc)
        self.assertIn("No messages in this room yet.", html_doc)
        # 320/390px mobile reflow & print styles
        self.assertIn("@media (max-width:520px)", html_doc)
        self.assertIn("@media print", html_doc)
        # Strict zero-JS invariant
        self.assertNotIn("<script", html_doc.lower())
        self.assertNotIn("<form", html_doc.lower())

    def test_format_utc_timestamp_rejects_non_finite(self) -> None:
        self.assertEqual(format_utc_timestamp(float("nan")), "—")
        self.assertEqual(format_utc_timestamp(float("inf")), "—")
        self.assertEqual(format_utc_timestamp(float("-inf")), "—")



class TestWebInboxUxStewardPass6(unittest.TestCase):
    def test_overflow_safe_cards_diag_and_tap_target_classes(self) -> None:
        inbox = render_inbox_html(
            role="gm-dot",
            rooms=[{"room_id": "ops", "title": "Ops", "unread_count": 1, "room_kind": "room"}],
            selected_room="ops",
            room_rows=[{"message_id": "m1", "sender": "codex", "preview": "hello", "created_at": 1700000000}],
            search_query="hello",
        )
        self.assertIn(".action-link{display:inline-flex;align-items:center;min-height:24px", inbox)
        self.assertIn("action-link", inbox)
        self.assertIn("code{overflow-wrap:anywhere}", inbox)
        self.assertIn(".card li{overflow-wrap:anywhere}", inbox)
        self.assertIn(".diag[open] summary:hover{border-radius:7px 7px 0 0}", inbox)
        self.assertIn("nav a{min-height:44px;padding:6px 12px}", inbox)

        status = render_status_html(
            {
                "ok": True,
                "status": "READY_READ_ONLY",
                "correlation_id": "corr-1",
                "generated_at": 1700000000,
                "doctor": {"loaded_modules": 29, "total_modules": 29, "registry_bindings": 8, "warnings": ["w" * 80]},
                "config": {"ok": True},
            },
            role="gm-dot",
        )
        self.assertIn("class='action-link' href='/?role=gm-dot'>Back to Inbox", status)
        self.assertIn("class='action-link' href='/api/health'>JSON Health", status)


class TestWebInboxComposeAndCsrf(unittest.TestCase):
    def test_csrf_token_generation_and_verification(self) -> None:
        from web_inbox_v0 import CSRF_BUCKET_SECONDS, generate_csrf_token, verify_csrf_token

        secret = b"synthetic-csrf-secret-32-bytes!!"
        now = 1_700_000_000.0
        tok = generate_csrf_token(secret, "gm-dot", "pilot-room", now=now)
        self.assertTrue(verify_csrf_token(secret, "gm-dot", tok, "pilot-room", now=now))
        # Valid across immediate next bucket boundary
        self.assertTrue(
            verify_csrf_token(secret, "gm-dot", tok, "pilot-room", now=now + CSRF_BUCKET_SECONDS)
        )
        # Expired after 2 buckets
        self.assertFalse(
            verify_csrf_token(secret, "gm-dot", tok, "pilot-room", now=now + 2 * CSRF_BUCKET_SECONDS)
        )
        # Wrong principal / room / secret / tampered / malformed
        self.assertFalse(verify_csrf_token(secret, "gemini", tok, "pilot-room", now=now))
        self.assertFalse(verify_csrf_token(secret, "gm-dot", tok, "other-room", now=now))
        self.assertFalse(verify_csrf_token(b"other-secret", "gm-dot", tok, "pilot-room", now=now))
        self.assertFalse(verify_csrf_token(secret, "gm-dot", tok[:-1] + ("0" if tok[-1] != "0" else "1"), "pilot-room", now=now))
        self.assertFalse(verify_csrf_token(secret, "gm-dot", "malformed", "pilot-room", now=now))
        self.assertFalse(verify_csrf_token(secret, "gm-dot", None, "pilot-room", now=now))

    def test_compose_form_rendered_escaped_accessible_and_zero_js(self) -> None:
        html_doc = render_inbox_html(
            role="gm-dot",
            rooms=[{"room_id": "pilot-room", "title": "Pilot", "unread_count": 0, "room_kind": "room"}],
            selected_room="pilot-room",
            room_rows=[],
            can_compose=True,
            csrf_token="123:" + "a" * 64,
            new_msg_csrf_token="123:" + "b" * 64,
            form_error="<script>alert(1)</script>",
            form_body="<img src=x onerror=alert(1)>",
            form_room_id="pilot-room",
            allowed_room_ids=["pilot-room"],
        )
        self.assertIn("<form method='POST' action='/inbox/rooms/pilot-room/messages'", html_doc)
        self.assertIn("<form method='POST' action='/inbox/messages'", html_doc)
        self.assertIn("name='csrf_token'", html_doc)
        self.assertIn("<label class='compose-label'", html_doc)
        self.assertIn("min-height:44px", html_doc)
        self.assertIn("--btn-bg:#4f46e5", html_doc)
        self.assertIn("--btn-bg:#818cf8", html_doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_doc)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html_doc)
        self.assertNotIn("<script>", html_doc)
        self.assertNotIn("<img ", html_doc)
        self.assertNotIn("http://", html_doc)
        self.assertNotIn("https://", html_doc)


class TestWebInboxUxStewardRound3(unittest.TestCase):
    def test_sender_filter_pills_status_dots_role_badges_unread_divider_and_motion(self) -> None:
        html_doc = render_inbox_html(
            role="gm-dot",
            rooms=[{"room_id": "pilot", "title": "Pilot Room", "unread_count": 1, "room_kind": "room"}],
            selected_room="pilot",
            room_rows=[
                {"message_id": "m1", "sender": "gm-dot", "preview": "First", "created_at": 1700000000},
                {"message_id": "m2", "sender": "gemini", "preview": "Second", "created_at": 1700000060, "unread": True},
                {"message_id": "m3", "sender": "<bad>", "preview": "Third", "created_at": 1700000120, "unread": True},
            ],
            presence={"state": "ONLINE"},
            search_query="gemini",
        )
        # Sender filter pills (zero-JS links, active aria-current, XSS escaped)
        self.assertIn("class='filter-bar'", html_doc)
        self.assertIn("All (3)", html_doc)
        self.assertIn("href='/?role=gm-dot&amp;room_id=pilot&amp;q=gemini' aria-current='true'", html_doc)
        self.assertIn("&lt;bad&gt;", html_doc)
        self.assertNotIn("<bad>", html_doc)
        # Decorative status dots paired with text labels
        self.assertIn("class='status-dot status-dot-ok' aria-hidden='true'></span>Presence: ONLINE", html_doc)
        self.assertIn("status-dot status-dot-accent", html_doc)
        # Unread divider bar shown once before first unread row
        self.assertEqual(html_doc.count("class='unread-divider'"), 1)
        self.assertIn("New unread messages", html_doc)
        # Reduced-motion safe CSS transitions
        self.assertIn("@media (prefers-reduced-motion:no-preference)", html_doc)
        self.assertIn("@media (prefers-reduced-motion:reduce)", html_doc)
        # Sticky header & strict read-only zero-JS invariants
        self.assertIn("header{position:sticky;top:0", html_doc)
        self.assertNotIn("<script", html_doc.lower())
        self.assertNotIn("<form", html_doc.lower())

        # Unfiltered view highlights self sender with (you) cue
        unfiltered = render_inbox_html(
            role="gm-dot",
            rooms=[{"room_id": "pilot", "title": "Pilot Room", "unread_count": 0, "room_kind": "room"}],
            selected_room="pilot",
            room_rows=[{"message_id": "m1", "sender": "gm-dot", "preview": "Self", "created_at": 1700000000}],
            presence={"state": "ONLINE"},
        )
        self.assertIn("role-badge role-badge-self", unfiltered)
        self.assertIn("gm-dot (you)", unfiltered)
        self.assertNotIn("class='unread-divider'", unfiltered)

    def test_status_kpi_strip_and_empty_state_onboarding(self) -> None:
        empty_html = render_inbox_html(role="gemini", rooms=[])
        self.assertIn("Health Status", empty_html)
        self.assertIn("href='/status?role=gemini'", empty_html)

        compose_empty = render_inbox_html(
            role="gemini",
            rooms=[{"room_id": "r1", "title": "R1", "unread_count": 0, "room_kind": "room"}],
            selected_room="r1",
            room_rows=[],
            can_compose=True,
            csrf_token="123:" + "c" * 64,
        )
        self.assertIn("Use the reply form below to post the first message.", compose_empty)
        self.assertIn("class='compose-actions'", compose_empty)

        status_html = render_status_html(
            {
                "ok": True,
                "status": "READY_READ_ONLY",
                "correlation_id": "corr-v3",
                "generated_at": 1700000000,
                "doctor": {"loaded_modules": 29, "total_modules": 29, "registry_bindings": 8, "warnings": []},
                "config": {"ok": True},
            },
            role="gemini",
        )
        self.assertIn("class='kpi-grid'", status_html)
        self.assertIn("29/29", status_html)
        self.assertIn("kpi-label'>Bindings</span>", status_html)
        self.assertIn("status-dot status-dot-ok", status_html)


class TestWebInboxRoadmapV3(unittest.TestCase):
    def test_reply_to_and_in_reply_to_anchors_and_escaping(self) -> None:
        html_out = render_inbox_html(
            role="gemini",
            rooms=[{"room_id": "r1", "title": "R1", "unread_count": 0, "room_kind": "room"}],
            selected_room="r1",
            room_rows=[
                {
                    "message_id": "m-parent",
                    "sender": "vesper",
                    "preview": "Parent <b>hello</b> world message text",
                    "created_at": 1700000000,
                },
                {
                    "message_id": "m-child-1",
                    "sender": "gemini",
                    "reply_to": "m-parent",
                    "preview": "Direct reply",
                    "created_at": 1700000010,
                },
                {
                    "message_id": "m-child-2",
                    "sender": "muse",
                    "in_reply_to": "m-missing<script>",
                    "preview": "Orphan reply",
                    "created_at": 1700000020,
                },
            ],
        )
        self.assertIn("id='msg-m-parent'", html_out)
        self.assertIn("id='msg-m-child-1'", html_out)
        self.assertIn("href='#msg-m-parent'", html_out)
        self.assertIn("vesper: Parent &lt;b&gt;hello&lt;/b&gt; world message text", html_out)
        self.assertIn("Parent not shown in this view", html_out)
        self.assertNotIn("href='#msg-m-missing", html_out)
        self.assertNotIn("<script>", html_out)

    def test_density_compact_toggle_preserves_role_room_and_query(self) -> None:
        rooms = [{"room_id": "r1", "title": "R1", "unread_count": 0, "room_kind": "room"}]
        rows = [
            {"message_id": "m1", "sender": "vesper", "preview": "hello", "created_at": 1700000000},
        ]
        comf = render_inbox_html(
            role="gemini",
            rooms=rooms,
            selected_room="r1",
            room_rows=rows,
            search_query="vesper",
            density="comfortable",
        )
        self.assertNotIn("class='density-compact'", comf)
        self.assertIn("role=gemini&amp;room_id=r1&amp;q=vesper&amp;density=compact", comf)
        self.assertIn("class='density-pill' href='/?role=gemini&amp;room_id=r1&amp;q=vesper' aria-current='true'>Comfortable</a>", comf)

        comp = render_inbox_html(
            role="gemini",
            rooms=rooms,
            selected_room="r1",
            room_rows=rows,
            search_query="vesper",
            density="compact",
        )
        self.assertIn("<body class='density-compact'>", comp)
        self.assertIn("density=compact' aria-current='true'>Compact</a>", comp)
        self.assertIn("href='/?role=gemini&amp;room_id=r1&amp;density=compact'", comp)


    def test_sort_toggle_refresh_and_state_preservation(self) -> None:
        from web_inbox_v0 import normalize_sort

        self.assertEqual(normalize_sort(None), "oldest")
        self.assertEqual(normalize_sort("invalid"), "oldest")
        self.assertEqual(normalize_sort("newest"), "newest")
        self.assertEqual(normalize_sort("  NEWEST "), "newest")

        rows = [
            {
                "message_id": "m-first",
                "sender": "alice",
                "preview": "First message",
                "created_at": 1766448000,
                "delivery_status": "DELIVERED",
            },
            {
                "message_id": "m-second",
                "sender": "bob",
                "reply_to": "m-first",
                "preview": "Second message",
                "created_at": 1766448060,
                "delivery_status": "DELIVERED",
            },
        ]
        html_newest = render_inbox_html(
            role="alice",
            rooms=[{"room_id": "pilot-room", "title": "Pilot", "unread_count": 1, "room_kind": "GROUP"}],
            selected_room="pilot-room",
            room_rows=rows,
            presence={"state": "ONLINE"},
            search_query="message",
            density="compact",
            sort="newest",
            rendered_at=1766448120,
            can_compose=True,
            csrf_token="123:abc",
            new_msg_csrf_token="123:def",
        )
        # Newest row appears before oldest row while reply_to preview still resolves.
        self.assertLess(html_newest.index("id='msg-m-second'"), html_newest.index("id='msg-m-first'"))
        self.assertIn("href='#msg-m-first'", html_newest)
        self.assertIn("First message", html_newest)
        # Segmented toggles and Refresh link preserve role, room_id, q, density, and sort.
        self.assertIn("class='sort-toggle'", html_newest)
        self.assertIn("class='density-toggle'", html_newest)
        self.assertIn("aria-current='true'>Newest</a>", html_newest)
        self.assertIn("aria-current='true'>Compact</a>", html_newest)
        self.assertIn(
            "href='/?role=alice&amp;room_id=pilot-room&amp;q=message&amp;density=compact&amp;sort=newest'>&#8635; Refresh</a>",
            html_newest,
        )
        self.assertIn("href='/?role=alice&amp;density=compact&amp;sort=newest'", html_newest)
        # Pure HTML timestamp chip, zero meta-refresh, zero script tags.
        self.assertIn("<time datetime='2025-12-23T00:02:00Z'>2025-12-23 00:02:00Z</time>", html_newest)
        self.assertNotIn("http-equiv='refresh'", html_newest.lower())
        self.assertNotIn('http-equiv="refresh"', html_newest.lower())
        self.assertNotIn("<script", html_newest.lower())
        # Hidden form fields preserve density/sort/q across compose POST.
        self.assertIn("<input type='hidden' name='density' value='compact'>", html_newest)
        self.assertIn("<input type='hidden' name='sort' value='newest'>", html_newest)
        self.assertIn("<input type='hidden' name='q' value='message'>", html_newest)
        # Copy-friendly monospace ID chip and mobile >=44px controls in CSS.
        self.assertIn("-webkit-user-select:all;user-select:all;overflow-wrap:anywhere", html_newest)
        self.assertIn(".filter-pill,.refresh-link,.page-link,.clear-link{min-height:44px", html_newest)
        self.assertIn(".density-pill,.sort-pill{min-height:44px", html_newest)

    def test_status_page_has_refresh_link_time_chip_and_id_chip(self) -> None:
        html_status = render_status_html(
            {
                "ok": True,
                "status": "READY_READ_ONLY",
                "correlation_id": "corr-abc-123",
                "generated_at": 1766448120,
                "doctor": {"loaded_modules": 10, "total_modules": 10, "registry_bindings": 2},
                "config": {"ok": True},
                "wake_authority": "NONE",
            },
            role="gm-dot",
        )
        self.assertIn("href='/status?role=gm-dot'>&#8635; Refresh</a>", html_status)
        self.assertIn("<time datetime='2025-12-23T00:02:00Z'>2025-12-23 00:02:00Z</time>", html_status)
        self.assertIn("<code class='id-chip'>corr-abc-123</code>", html_status)
        self.assertNotIn("http-equiv", html_status.lower())
        self.assertNotIn("<script", html_status.lower())


if __name__ == "__main__":
    unittest.main()


class TestWebInboxSearchPaginationSummary(unittest.TestCase):
    def test_search_chip_singular_plural_escape_and_clear_preserves_params(self) -> None:
        import web_inbox_v0

        rows = [
            {"message_id": "m1", "sender": "muse", "preview": "alpha beta", "created_at": 1766400000},
            {"message_id": "m2", "sender": "vesper", "preview": "alpha gamma", "created_at": 1766400060},
            {"message_id": "m3", "sender": "muse", "preview": "delta", "created_at": 1766400120},
        ]
        rooms = [{"room_id": "ops-1", "title": "Ops 1", "room_kind": "room", "unread_count": 1}]

        one_hit = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="ops-1",
            room_rows=rows,
            search_query="delta",
            density="compact",
            sort="newest",
            limit=10,
        )
        self.assertIn("search-chip", one_hit)
        self.assertIn("Showing 1 match for text &ldquo;delta&rdquo;", one_hit)
        self.assertIn(
            "href='/?role=gm-dot&amp;room_id=ops-1&amp;density=compact&amp;sort=newest&amp;limit=10'>Clear</a>",
            one_hit,
        )

        two_hits = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="ops-1",
            room_rows=rows,
            search_query="alpha",
            density="comfortable",
            sort="oldest",
        )
        self.assertIn("Showing 2 matches for text &ldquo;alpha&rdquo;", two_hits)

        xss_hit = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="ops-1",
            room_rows=rows,
            search_query="<script>alert(1)</script>",
        )
        self.assertNotIn("<script>", xss_hit)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", xss_hit)
        self.assertIn("Showing 0 matches for text", xss_hit)

    def test_pagination_bounds_and_prev_next_preserve_query_params(self) -> None:
        import web_inbox_v0

        self.assertEqual(web_inbox_v0.normalize_limit(None), web_inbox_v0.DEFAULT_PAGE_LIMIT)
        self.assertEqual(web_inbox_v0.normalize_limit("0"), 1)
        self.assertEqual(web_inbox_v0.normalize_limit("-5"), 1)
        self.assertEqual(web_inbox_v0.normalize_limit("999"), 100)
        self.assertEqual(web_inbox_v0.normalize_limit("abc"), web_inbox_v0.DEFAULT_PAGE_LIMIT)
        self.assertEqual(web_inbox_v0.normalize_limit(True), web_inbox_v0.DEFAULT_PAGE_LIMIT)
        self.assertEqual(web_inbox_v0.normalize_offset("-10"), 0)
        self.assertEqual(web_inbox_v0.normalize_offset("999999999"), web_inbox_v0.MAX_PAGE_OFFSET)
        self.assertEqual(web_inbox_v0.normalize_offset(None, page="3", limit=5), 10)
        self.assertEqual(web_inbox_v0.normalize_offset("7", page="3", limit=5), 7)

        rows = [
            {"message_id": f"m-{i:02d}", "sender": "muse", "preview": f"msg {i}", "created_at": 1766400000 + i * 60}
            for i in range(1, 6)
        ]
        rooms = [{"room_id": "ops-1", "title": "Ops 1", "room_kind": "room", "unread_count": 0}]

        p2 = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="ops-1",
            room_rows=rows,
            search_query="msg",
            density="compact",
            sort="newest",
            limit=2,
            offset=2,
        )
        self.assertIn("Showing 3&ndash;4 of 5 &middot; Page 2 of 3", p2)
        self.assertIn("m-03", p2)
        self.assertIn("m-02", p2)
        self.assertNotIn("m-05", p2)
        self.assertNotIn("m-01", p2)
        self.assertIn(
            "rel='prev' href='/?role=gm-dot&amp;room_id=ops-1&amp;q=msg&amp;density=compact&amp;sort=newest&amp;limit=2'",
            p2,
        )
        self.assertIn(
            "rel='next' href='/?role=gm-dot&amp;room_id=ops-1&amp;q=msg&amp;density=compact&amp;sort=newest&amp;limit=2&amp;offset=4'",
            p2,
        )
        self.assertIn("Visible messages: 2", p2)
        self.assertIn(".page-link,.clear-link{min-height:44px;padding:6px 12px}", p2)

        p_page = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="ops-1",
            room_rows=rows,
            limit=2,
            page=3,
        )
        self.assertIn("Page 3 of 3", p_page)
        self.assertIn("m-05", p_page)
        self.assertIn("aria-disabled='true'", p_page)

        p_oor = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="ops-1",
            room_rows=rows,
            limit=2,
            offset=50,
        )
        self.assertIn("No messages on this page. Use Prev to return to earlier messages.", p_oor)
        self.assertIn("0 of 5 &middot; Offset 50", p_oor)

    def test_room_summary_strip_counts_and_last_activity_utc(self) -> None:
        import web_inbox_v0

        rooms = [
            {"room_id": "r1", "title": "Room 1", "room_kind": "room", "unread_count": 2, "last_activity": 1766400000},
            {"room_id": "r2", "title": "Room 2", "room_kind": "dm", "unread_count": 0, "last_activity": 1766403600},
        ]
        html_no_sel = web_inbox_v0.render_inbox_html(role="gm-dot", rooms=rooms)
        self.assertIn("room-summary-strip", html_no_sel)
        self.assertIn("Rooms: 2", html_no_sel)
        self.assertIn("Visible messages: 0", html_no_sel)
        self.assertIn("Last activity: <time datetime='2025-12-22T11:40:00Z'>2025-12-22 11:40:00Z</time>", html_no_sel)

        rows = [
            {"message_id": "m1", "sender": "muse", "preview": "hi", "created_at": 1766407200},
        ]
        html_sel = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="r1",
            room_rows=rows,
        )
        self.assertIn("Visible messages: 1", html_sel)
        self.assertIn("Last activity: <time datetime='2025-12-22T12:40:00Z'>2025-12-22 12:40:00Z</time>", html_sel)

    def test_quick_jump_to_reply_anchor_and_scroll_margin(self) -> None:
        import web_inbox_v0

        rooms = [{"room_id": "ops-1", "title": "Ops", "room_kind": "room", "unread_count": 0}]
        rows = [{"message_id": "m1", "sender": "muse", "preview": "hello", "created_at": 1766400000}]

        # Read-only view: no Jump to reply link and no compose form anchor
        html_ro = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="ops-1",
            room_rows=rows,
            can_compose=False,
        )
        self.assertNotIn("href='#compose'", html_ro)
        self.assertNotIn("id='compose'", html_ro)

        # Authenticated compose view: Jump to reply link, id='compose', scroll-margin-top:96px
        html_rw = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="ops-1",
            room_rows=rows,
            can_compose=True,
            csrf_token="tok_abc123",
        )
        self.assertIn("href='#compose'", html_rw)
        self.assertIn("Jump to reply", html_rw)
        self.assertIn("id='compose' class='compose-form'", html_rw)
        self.assertIn("scroll-margin-top:96px", html_rw)
        self.assertIn(".jump-link", html_rw)
        self.assertIn("min-height:44px", html_rw)

    def test_paginated_top_anchor_link(self) -> None:
        import web_inbox_v0

        rooms = [{"room_id": "ops-1", "title": "Ops", "room_kind": "room", "unread_count": 0}]
        rows = [
            {"message_id": f"m{i}", "sender": "muse", "preview": f"msg {i}", "created_at": 1766400000 + i}
            for i in range(5)
        ]

        # Non-paginated: no Top anchor link inside pagination
        html_single = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="ops-1",
            room_rows=rows,
            limit=20,
            offset=0,
        )
        self.assertNotIn("top-link", html_single)

        # Paginated: Top anchor link points to #room-heading with scroll-margin-top:96px
        html_paged = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="ops-1",
            room_rows=rows,
            limit=2,
            offset=0,
        )
        self.assertIn("<nav class='pagination'", html_paged)
        self.assertIn("class='filter-pill jump-link top-link' href='#room-heading'", html_paged)
        self.assertIn("&#8593; Top", html_paged)
        self.assertIn("#room-heading,tr[id^='msg-']{scroll-margin-top:96px}", html_paged)

    def test_room_switcher_bar_preserves_query_state(self) -> None:
        import web_inbox_v0

        rooms = [
            {"room_id": "ops-1", "title": "Ops Room", "room_kind": "room", "unread_count": 1, "message_count": 7},
            {"room_id": "pilot-2", "title": "Pilot Room", "room_kind": "room", "unread_count": 0, "message_count": 3},
        ]
        rows = [{"message_id": "m1", "sender": "muse", "preview": "hello", "created_at": 1766400000}]
        html_out = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="ops-1",
            room_rows=rows,
            density="compact",
            sort="newest",
            limit=5,
        )
        self.assertIn("class='room-switcher'", html_out)
        self.assertIn("aria-label='Switch room'", html_out)
        self.assertIn(
            "href='/?role=gm-dot&amp;room_id=ops-1&amp;density=compact&amp;sort=newest&amp;limit=5' aria-current='page'",
            html_out,
        )
        self.assertIn(
            "href='/?role=gm-dot&amp;room_id=pilot-2&amp;density=compact&amp;sort=newest&amp;limit=5'",
            html_out,
        )
        self.assertIn("<span class='room-count' aria-label='7 messages'>7</span>", html_out)
        self.assertIn("<span class='room-count' aria-label='3 messages'>3</span>", html_out)
        self.assertIn(".room-switcher-pill", html_out)

    def test_search_highlight_xss_safe_and_entity_safe(self) -> None:
        import web_inbox_v0

        # Case-insensitive highlighting
        self.assertEqual(
            web_inbox_v0.highlight_escaped_text("Hello WORLD and world", "world"),
            "Hello <mark class='search-hit'>WORLD</mark> and <mark class='search-hit'>world</mark>",
        )
        # XSS payload MUST be escaped BEFORE wrapping inside <mark>
        xss_out = web_inbox_v0.highlight_escaped_text("<script>alert(1)</script>", "<script>")
        self.assertNotIn("<script>", xss_out)
        self.assertIn("<mark class='search-hit'>&lt;script&gt;</mark>", xss_out)
        # HTML entity safety: searching "amp" in "a & b" must NOT match inside &amp;
        amp_out = web_inbox_v0.highlight_escaped_text("a & b ramp", "amp")
        self.assertIn("a &amp; b r<mark class='search-hit'>amp</mark>", amp_out)
        self.assertNotIn("&<mark", amp_out)

        # Wired into render_inbox_html with WCAG AA light/dark CSS
        rooms = [{"room_id": "ops-1", "title": "Ops", "room_kind": "room", "unread_count": 0}]
        rows = [{"message_id": "m1", "sender": "muse", "preview": "Deploy <img src=x> OK", "created_at": 1766400000}]
        html_out = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="ops-1",
            room_rows=rows,
            search_query="deploy",
        )
        self.assertIn("<mark class='search-hit'>Deploy</mark>", html_out)
        self.assertNotIn("<img src=x>", html_out)
        self.assertIn("&lt;img src=x&gt;", html_out)
        self.assertIn("--mark-bg:#fde68a;--mark-fg:#18181b", html_out)
        self.assertIn("--mark-bg:#854d0e;--mark-fg:#fef9c3", html_out)

    def test_status_server_version_chip_and_backup_manifest_lines(self) -> None:
        import web_inbox_v0

        report = {
            "ok": True,
            "status": "READY_READ_ONLY",
            "correlation_id": "cid-abc-123",
            "generated_at": 1766400000,
            "doctor": {
                "loaded_modules": 29,
                "total_modules": 29,
                "registry_bindings": 8,
                "poll_only_ok": True,
                "wake_none_ok": True,
                "warnings": [],
                "backup_dir": {"ok": True, "backup_count": 3, "latest_age_s": 120.4},
                "manifest": {"ok": True, "missing": [], "modified": []},
            },
            "config": {"ok": True},
        }
        html_out = web_inbox_v0.render_status_html(report, role="gm-dot", server_version="0.1")
        self.assertIn("Server Version", html_out)
        self.assertIn("<code class='id-chip'>0.1</code>", html_out)
        self.assertIn("<code class='id-chip'>cid-abc-123</code>", html_out)
        self.assertIn("ok=True count=3 latest_age=120s ago", html_out)
        self.assertIn("ok=True missing=0 modified=0", html_out)

    def test_print_css_hides_chrome_and_compose_dock(self) -> None:
        import web_inbox_v0

        html_out = web_inbox_v0.render_inbox_html(role="gm-dot", rooms=[])
        self.assertIn("@media print", html_out)
        self.assertIn(".room-switcher", html_out)
        self.assertIn(".compose-form", html_out)
        self.assertIn(".refresh-link", html_out)
        self.assertIn(".search-status .clear-link", html_out)
        self.assertIn("mark.search-hit{background:#eee!important", html_out)

    def test_roadmap_v4_zero_js_ux_and_a11y_polish(self) -> None:
        import web_inbox_v0

        rooms = [
            {"room_id": "pilot-room", "title": "Pilot Room", "unread_count": 2, "message_count": 5, "room_kind": "group"},
            {"room_id": "ops-room", "title": "Ops Room", "unread_count": 0, "message_count": 3, "room_kind": "group"},
        ]
        # Empty room first-run guidance + unread/total summary + role switcher + prefers-contrast: more
        empty_html = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="pilot-room",
            room_rows=[],
            can_compose=True,
            csrf_token="123:" + "a" * 64,
            available_roles=["gm-dot", "muse", "vesper"],
        )
        self.assertIn("class='empty-state'", empty_html)
        self.assertIn("No messages in this room yet", empty_html)
        self.assertIn("Jump to reply form", empty_html)
        self.assertIn("Unread: 2", empty_html)
        self.assertIn("2 new", empty_html)
        self.assertIn("class='role-switcher'", empty_html)
        self.assertIn("aria-label='Switch role'", empty_html)
        self.assertIn("role=muse", empty_html)
        self.assertIn("prefers-contrast:more", empty_html)
        self.assertIn("role='region' aria-label='Messages in room pilot-room' tabindex='0'", empty_html)
        self.assertIn("<caption class='sr-only'>Messages in room pilot-room</caption>", empty_html)

        # Authenticated session without available_roles does NOT render role switcher
        no_switcher = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="pilot-room",
            room_rows=[
                {"message_id": "m-1", "sender": "muse", "preview": "hello root", "created_at": 1766400000},
                {"message_id": "m-2", "sender": "gm-dot", "preview": "nested reply", "reply_to": "m-1", "created_at": 1766400010},
            ],
        )
        self.assertNotIn("<nav class='role-switcher'", no_switcher)
        self.assertIn("class='msg-cell-reply'", no_switcher)

        # Filtered empty state offers clear ?q= link
        filt_empty = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="pilot-room",
            room_rows=[{"message_id": "m-1", "sender": "muse", "preview": "hello", "created_at": 1766400000}],
            search_query="nonexistent-term",
        )
        self.assertIn("No messages matched", filt_empty)
        self.assertIn("clear <code>?q=</code>", filt_empty)

        # Status table-wrap is keyboard-scrollable region
        status_html = web_inbox_v0.render_status_html(
            {
                "ok": True,
                "status": "READY_READ_ONLY",
                "correlation_id": "cid-v4",
                "generated_at": 1766400000,
                "doctor": {"loaded_modules": 29, "total_modules": 29, "registry_bindings": 8, "poll_only_ok": True, "wake_none_ok": True, "warnings": []},
                "config": {"ok": True},
            }
        )
        self.assertIn("role='region' aria-label='Operator health checks' tabindex='0'", status_html)
        self.assertIn("<caption class='sr-only'>LDW Relay operator health checks</caption>", status_html)
        self.assertIn("prefers-contrast:more", status_html)

    def test_highlight_escaped_text_uses_cached_pattern_safely(self) -> None:
        import web_inbox_v0

        out = web_inbox_v0.highlight_escaped_text("Check <tag> &amp; Relay", "tag")
        self.assertIn("<mark class='search-hit'>tag</mark>", out)
        self.assertNotIn("<tag>", out)
        self.assertIn("&lt;<mark class='search-hit'>tag</mark>&gt;", out)
