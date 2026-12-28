"""Zero-JS UX, CSS, WCAG 2.2 AA / ARIA, and XSS contract audit for web_inbox_v0."""
from __future__ import annotations

import re
import unittest

import web_inbox_v0

_INLINE_HANDLER_RE = re.compile(r"<[a-z][^>]*\son[a-z]+\s*=", re.IGNORECASE)


def _sample_rooms() -> list[dict[str, object]]:
    return [
        {
            "room_id": "pilot-room",
            "title": "Pilot Room",
            "unread_count": 2,
            "message_count": 3,
            "room_kind": "group",
        },
        {
            "room_id": "ops-room",
            "title": "Ops Room",
            "unread_count": 0,
            "message_count": 1,
            "room_kind": "group",
        },
    ]


def _sample_rows() -> list[dict[str, object]]:
    return [
        {
            "message_id": "m-1",
            "sender": "muse",
            "preview": "Initial status check &amp; baseline",
            "created_at": 1766400000,
        },
        {
            "message_id": "m-2",
            "sender": "gm-dot",
            "preview": "Reply confirmed for pilot-room",
            "reply_to": "m-1",
            "created_at": 1766400010,
        },
    ]


def _sample_health_report(*, ok: bool = True) -> dict[str, object]:
    return {
        "ok": ok,
        "status": "READY_READ_ONLY" if ok else "DEGRADED",
        "correlation_id": "cid-audit-415",
        "generated_at": 1766400000,
        "doctor": {
            "loaded_modules": 29,
            "total_modules": 29,
            "registry_bindings": 8,
            "poll_only_ok": True,
            "wake_none_ok": True,
            "warnings": [] if ok else ["Synthetic warning"],
            "backup_dir": {"ok": ok, "backup_count": 3, "latest_age_s": 90.0},
            "manifest": {"ok": True, "missing": [], "modified": []},
        },
        "config": {"ok": True},
    }


def _extract_css(doc: str) -> str:
    match = re.search(r"<style>(.*?)</style>", doc, re.DOTALL)
    assert match is not None, "missing inline <style> block"
    return match.group(1)


class TestUxA11yAudit(unittest.TestCase):
    def _all_views(self) -> dict[str, str]:
        rooms = _sample_rooms()
        rows = _sample_rows()
        csrf = "123:" + "a" * 64
        return {
            "inbox": web_inbox_v0.render_inbox_html(
                role="gm-dot",
                rooms=rooms,
                selected_room="pilot-room",
                room_rows=rows,
                can_compose=True,
                csrf_token=csrf,
                available_roles=["gm-dot", "muse", "vesper"],
                search_query="Reply",
            ),
            "empty_room": web_inbox_v0.render_inbox_html(
                role="gm-dot",
                rooms=rooms,
                selected_room="pilot-room",
                room_rows=[],
                can_compose=True,
                csrf_token=csrf,
            ),
            "filtered_empty": web_inbox_v0.render_inbox_html(
                role="gm-dot",
                rooms=rooms,
                selected_room="pilot-room",
                room_rows=rows,
                search_query="does-not-match-anything",
            ),
            "status_ok": web_inbox_v0.render_status_html(
                _sample_health_report(ok=True), role="gm-dot", server_version="0.1"
            ),
            "status_degraded": web_inbox_v0.render_status_html(
                _sample_health_report(ok=False), role="gm-dot", server_version="0.1"
            ),
            "error": web_inbox_v0.render_error_html(
                code="NOT_FOUND", message="Room missing", role="gm-dot"
            ),
            "landing": web_inbox_v0._render_landing_html(),
        }

    def test_zero_js_and_core_landmarks_all_views(self) -> None:
        for name, doc in self._all_views().items():
            with self.subTest(view=name):
                self.assertTrue(doc.startswith("<!doctype html>"))
                self.assertIn("<html lang='en'>", doc)
                self.assertIn("name='viewport'", doc)
                self.assertNotIn("<script", doc.lower())
                self.assertIsNone(_INLINE_HANDLER_RE.search(doc))
                self.assertIn("<a class='skip-link' href='#main'>Skip to main content</a>", doc)
                self.assertIn("<header>", doc)
                self.assertIn("<nav aria-label='Inbox views'>", doc)
                self.assertIn("<main id='main' tabindex='-1'>", doc)
                self.assertIn("<footer>", doc)

    def test_css_contract_tokens_motion_contrast_print_mobile(self) -> None:
        css = _extract_css(self._all_views()["inbox"])
        self.assertEqual(css.count("{"), css.count("}"))
        self.assertIn("color-scheme:light dark", css)
        self.assertIn(":focus-visible{outline:", css)
        self.assertIn("@media (prefers-color-scheme:dark)", css)
        self.assertIn("@media (prefers-contrast:more)", css)
        self.assertIn("@media (prefers-reduced-motion:no-preference)", css)
        self.assertIn("@media (prefers-reduced-motion:reduce)", css)
        self.assertIn("@media print", css)
        self.assertIn("@media (max-width:520px)", css)
        self.assertIn("min-height:44px", css)
        self.assertIn("scroll-margin-top:96px", css)
        self.assertIn("overflow-wrap:anywhere", css)

    def test_table_regions_and_xss_escaping(self) -> None:
        views = self._all_views()
        self.assertIn(
            "role='region' aria-label='Messages in room pilot-room' tabindex='0'",
            views["inbox"],
        )
        self.assertIn("<caption class='sr-only'>Messages in room pilot-room</caption>", views["inbox"])
        self.assertIn("<mark class='search-hit'>Reply</mark>", views["inbox"])
        self.assertIn("role='region' aria-label='Operator health checks' tabindex='0'", views["status_ok"])
        self.assertIn("class='empty-state'", views["empty_room"])
        self.assertIn("class='empty-state'", views["filtered_empty"])
        self.assertIn("role='alert'", views["error"])
        self.assertIn("aria-labelledby='warn-heading'", views["status_degraded"])

        xss_probe = "<img src=x onerror=alert(1)>"
        rendered = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=[{"room_id": "xss-room", "title": xss_probe, "unread_count": 1, "message_count": 1}],
            selected_room="xss-room",
            room_rows=[{"message_id": "m-x", "sender": xss_probe, "preview": xss_probe, "created_at": 1766400000}],
            search_query="onerror",
            form_error=xss_probe,
            can_compose=True,
            csrf_token="123:" + "b" * 64,
        )
        self.assertNotIn(xss_probe, rendered)
        self.assertIn("&lt;img src=x ", rendered)
        self.assertIsNone(_INLINE_HANDLER_RE.search(rendered))

    def test_navigation_density_role_switcher_and_status_xss_escaping(self) -> None:
        rooms = _sample_rooms()
        rows = _sample_rows()
        csrf = "123:" + "c" * 64
        with_roles = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="pilot-room",
            room_rows=rows,
            can_compose=True,
            csrf_token=csrf,
            available_roles=["gm-dot", "muse"],
            density="compact",
            sort="oldest",
            limit=1,
        )
        without_roles = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="pilot-room",
            room_rows=rows,
            can_compose=False,
        )
        self.assertIn("class='role-switcher'", with_roles)
        self.assertNotIn("class='role-switcher'", without_roles)
        self.assertIn("href='#compose'", with_roles)
        self.assertIn("href='#room-heading'", with_roles)
        self.assertIn("class='id-chip'", with_roles)
        self.assertIn("<time ", with_roles)
        self.assertIn("aria-current=", with_roles)
        self.assertIn("class='density-compact'", with_roles)

        xss_probe = "<script>alert(1)</script>"
        degraded = _sample_health_report(ok=False)
        degraded["doctor"]["warnings"] = [xss_probe]  # type: ignore[index]
        status_doc = web_inbox_v0.render_status_html(
            degraded, role="gm-dot", server_version="0.1"
        )
        self.assertNotIn(xss_probe, status_doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", status_doc)

        q_doc = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=rooms,
            selected_room="pilot-room",
            room_rows=rows,
            search_query="<svg onload=alert(1)>",
        )
        self.assertNotIn("<svg onload=alert(1)>", q_doc)
        self.assertIn("&lt;svg onload=alert(1)&gt;", q_doc)
        self.assertIsNone(_INLINE_HANDLER_RE.search(q_doc))


    def test_keyboard_shortcuts_and_provenance_badges_in_inbox(self) -> None:
        doc = web_inbox_v0.render_inbox_html(
            role="gm-dot",
            rooms=_sample_rooms(),
            selected_room="pilot-room",
            room_rows=[
                {
                    "message_id": "m-p1",
                    "sender": "muse",
                    "preview": "Verified message",
                    "created_at": 1766400000,
                    "reconciliation_key_scope": "SEPARATE_SECRET",
                },
                {
                    "message_id": "m-p2",
                    "sender": "gm-dot",
                    "preview": "Explicitly verified message",
                    "created_at": 1766400005,
                    "reconciliation_key_scope": "SEPARATE_SECRET",
                    "reconciliation_verified": True,
                },
                {
                    "message_id": "m-p3",
                    "sender": "gm-dot",
                    "preview": "Conflicting alias message",
                    "created_at": 1766400008,
                    "reconciliationKeyScope": "SEPARATE_SECRET",
                    "reconciliation_key_scope": "DELIVERY_SECRET_FALLBACK",
                    "reconciliation_verified": True,
                },
                {
                    "message_id": "m-p4",
                    "sender": "gm-dot",
                    "preview": "Legacy message",
                    "created_at": 1766400010,
                    "reconciliation_key_scope": "LEGACY_UNKNOWN",
                },
            ],
            can_compose=True,
            csrf_token="123:" + "d" * 64,
        )
        # TR #467 Finding 2: no unsupported aria-keyshortcuts in zero-JS view
        self.assertNotIn("aria-keyshortcuts", doc)
        self.assertIn("href='#compose'", doc)
        self.assertIn("Jump to reply", doc)
        # TR #467 Finding 1: scope alone is downgraded; only explicit verified=True is green
        body = doc.split("</style>", 1)[1]
        self.assertEqual(body.count("badge-prov-verified"), 1)
        self.assertIn("badge-prov-legacy", doc)
        self.assertIn("SEPARATE_SECRET", doc)
        self.assertIn("LEGACY_UNKNOWN", doc)
        self.assertNotIn("<script", doc.lower())


if __name__ == "__main__":
    unittest.main()
