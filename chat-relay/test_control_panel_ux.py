"""Unit tests for accessible zero-JS CrewStew control_panel_ux helpers."""
from __future__ import annotations

import unittest

import control_panel_ux as ux


class TestControlPanelUx(unittest.TestCase):
    def test_crewstew_naming_and_focus_css(self) -> None:
        self.assertEqual(ux.CREWSTEW_APP_NAME, "CrewStew")
        self.assertIn("CrewStew", ux.CREWSTEW_INBOX_TITLE)
        self.assertIn("CrewStew", ux.CREWSTEW_STATUS_TITLE)
        self.assertIn("CrewStew", ux.CREWSTEW_HEALTH_CAPTION)
        self.assertEqual(
            ux.CONTROL_PANEL_UX_CSS.count("{"),
            ux.CONTROL_PANEL_UX_CSS.count("}"),
        )
        self.assertIn(":focus-visible{outline:2px solid var(--focus)", ux.CONTROL_PANEL_UX_CSS)

    def test_status_pills_include_text_and_semantic_classes(self) -> None:
        cases = [
            ("RECEIVED", "badge-stage-received", "Received"),
            ("ACK", "badge-stage-ack", "Acknowledged"),
            ("START", "badge-stage-start", "Started"),
            ("TERMINAL", "badge-stage-terminal", "Terminal"),
            ("REPLY", "badge-stage-reply", "Replied"),
            ("PRE_DISPATCH_ROLLBACK", "badge-stage-rollback", "Rolled back before dispatch"),
            ("POST_DISPATCH_RECOVERY", "badge-stage-rollback", "Post-dispatch recovery required"),
        ]
        for raw, expected_cls, expected_title in cases:
            with self.subTest(stage=raw):
                pill = ux.render_status_pill(raw)
                self.assertIn(expected_cls, pill)
                self.assertIn(f"title='{expected_title}'", pill)
                self.assertIn("aria-hidden='true'", pill)
                self.assertIn(raw, pill)

    def test_error_alert_card_guidance_and_xss_escaping(self) -> None:
        card = ux.render_error_alert_card(
            code="PRE_DISPATCH_ROLLBACK",
            message="Stopped safely.",
            back_href="/?role=gm-dot",
        )
        self.assertIn("role='alert'", card)
        self.assertIn("No duplicate wake or message was sent.", card)
        self.assertIn("href='/?role=gm-dot'", card)

        xss = "<script>alert(1)</script>"
        escaped_card = ux.render_error_alert_card(code=xss, message=xss)
        self.assertNotIn(xss, escaped_card)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", escaped_card)
        self.assertNotIn("<script", escaped_card.lower())


if __name__ == "__main__":
    unittest.main()
