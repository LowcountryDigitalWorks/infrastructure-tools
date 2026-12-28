"""Unit tests for accessible zero-JS CrewStew control_panel_ux helpers."""
from __future__ import annotations

import unittest

import control_panel_ux as ux
import receiver_correlation as rc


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
            (
                rc.RECOVERY_PRE_DISPATCH_ROLLBACK,
                "badge-stage-rollback",
                "Rolled back before dispatch",
            ),
            (
                rc.RECOVERY_POST_DISPATCH_PENDING,
                "badge-stage-rollback",
                "Post-dispatch pending receipt reconciliation",
            ),
            (
                rc.RECOVERY_POST_DISPATCH_IN_FLIGHT,
                "badge-stage-ack",
                "Post-dispatch execution in flight",
            ),
            (
                rc.RECOVERY_POST_DISPATCH_TERMINAL,
                "badge-stage-received",
                "Post-dispatch terminal recorded — verify outcome",
            ),
            (
                rc.RECOVERY_TOMBSTONED_HOLD,
                "badge-stage-rollback",
                "Held: completed record tombstoned within replay window",
            ),
            (
                rc.RECOVERY_HORIZON_EXPIRED_HOLD,
                "badge-stage-rollback",
                "Held: replay horizon expired",
            ),
            (
                rc.RECOVERY_HISTORY_EXHAUSTED_HOLD,
                "badge-stage-rollback",
                "Held: history pruned; authoritative admission required",
            ),
            (
                "POST_DISPATCH_RECOVERY",
                "badge-stage-rollback",
                "Post-dispatch recovery required",
            ),
        ]
        for raw, expected_cls, expected_title in cases:
            with self.subTest(stage=raw):
                pill = ux.render_status_pill(raw)
                self.assertIn(expected_cls, pill)
                self.assertIn(f"title='{expected_title}'", pill)
                self.assertIn("aria-hidden='true'", pill)
                self.assertIn(raw, pill)

    def test_exact_recovery_states_have_guidance_without_assuming_success(self) -> None:
        all_states = (
            rc.RECOVERY_PRE_DISPATCH_ROLLBACK,
            rc.RECOVERY_POST_DISPATCH_PENDING,
            rc.RECOVERY_POST_DISPATCH_IN_FLIGHT,
            rc.RECOVERY_POST_DISPATCH_TERMINAL,
            rc.RECOVERY_TOMBSTONED_HOLD,
            rc.RECOVERY_HORIZON_EXPIRED_HOLD,
            rc.RECOVERY_HISTORY_EXHAUSTED_HOLD,
        )
        for state in all_states:
            with self.subTest(state=state):
                guidance = ux.format_error_guidance(state)
                self.assertTrue(guidance)
        self.assertIn(
            "not implied as success",
            ux.format_error_guidance(rc.RECOVERY_POST_DISPATCH_TERMINAL),
        )
        self.assertIn(
            "authenticated durable admission authority",
            ux.format_error_guidance(rc.RECOVERY_HISTORY_EXHAUSTED_HOLD),
        )

    def test_error_alert_card_guidance_escaping_and_local_href_only(self) -> None:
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

        for bad_href in (
            "javascript:alert(1)",
            "data:text/html,hi",
            "https://evil.example/phish",
            "//evil.example/phish",
            "/\\evil.example",
            "/ok\r\nLocation: evil",
            "",
        ):
            with self.subTest(back_href=bad_href):
                sanitized = ux.render_error_alert_card(
                    code="NOT_FOUND", message="Missing.", back_href=bad_href
                )
                self.assertIn("href='/'", sanitized)


    def test_provenance_badges_fail_closed_and_escape_xss(self) -> None:
        verified = ux.render_provenance_badge("SEPARATE_SECRET", verified=True)
        self.assertIn("badge-prov-verified", verified)
        self.assertIn("status-dot-ok", verified)
        self.assertIn("SEPARATE_SECRET", verified)

        # Downgrade when verified is explicitly False or unverified_legacy is True
        downgraded = ux.render_provenance_badge("SEPARATE_SECRET", verified=False)
        self.assertIn("badge-prov-legacy", downgraded)
        self.assertNotIn("badge-prov-verified", downgraded)

        legacy_override = ux.render_provenance_badge("SEPARATE_SECRET", unverified_legacy=True)
        self.assertIn("badge-prov-legacy", legacy_override)
        self.assertIn("LEGACY_UNKNOWN", legacy_override)

        fallback = ux.render_provenance_badge("DELIVERY_SECRET_FALLBACK", verified=False)
        self.assertIn("badge-prov-fallback", fallback)
        self.assertIn("DELIVERY_SECRET_FALLBACK", fallback)

        # TR #467 Finding 1: missing verified=None MUST NOT render green verified
        missing_verified = ux.render_provenance_badge("SEPARATE_SECRET", verified=None)
        self.assertIn("badge-prov-legacy", missing_verified)
        self.assertNotIn("badge-prov-verified", missing_verified)
        self.assertIn("unverified", missing_verified.lower())

        # TR #467 Finding 1: configured_only=True MUST render neutral (never green)
        cfg_badge = ux.render_provenance_badge("SEPARATE_SECRET", configured_only=True)
        self.assertIn("badge-prov-configured", cfg_badge)
        self.assertNotIn("badge-prov-verified", cfg_badge)
        self.assertIn("(configured)", cfg_badge)
        self.assertIn("does not prove any event was verified", cfg_badge.lower())

        # Tooltip/guidance must state MAC/key scope only, not authenticated operator execution
        self.assertIn("key scope only", verified.lower())
        self.assertIn("not authenticated real operator", ux.PROVENANCE_GUIDANCE["SEPARATE_SECRET"].lower())

        # resolve_provenance_fields: fail-closed alias & conflict resolution
        self.assertEqual(
            ux.resolve_provenance_fields({"reconciliation_key_scope": "SEPARATE_SECRET"}),
            ("SEPARATE_SECRET", None, False, False),
        )
        # Non-bool verified coerces to False
        self.assertEqual(
            ux.resolve_provenance_fields(
                {"reconciliation_key_scope": "SEPARATE_SECRET", "reconciliation_verified": "true"}
            ),
            ("SEPARATE_SECRET", False, False, False),
        )
        # Conflicting scope aliases fail closed
        self.assertEqual(
            ux.resolve_provenance_fields(
                {
                    "reconciliationKeyScope": "SEPARATE_SECRET",
                    "reconciliation_key_scope": "DELIVERY_SECRET_FALLBACK",
                    "reconciliationVerified": True,
                }
            ),
            ("LEGACY_UNKNOWN", False, True, True),
        )
        # Conflicting verified aliases fail closed
        self.assertEqual(
            ux.resolve_provenance_fields(
                {
                    "reconciliationKeyScope": "SEPARATE_SECRET",
                    "reconciliationVerified": True,
                    "reconciliation_verified": False,
                }
            ),
            ("LEGACY_UNKNOWN", False, True, True),
        )

        unconf = ux.render_provenance_badge("UNCONFIGURED")
        self.assertIn("badge-prov-unknown", unconf)
        self.assertIn("UNCONFIGURED", unconf)

        xss = ux.render_provenance_badge("<script>alert(1)</script>")
        self.assertNotIn("<script", xss.lower())
        self.assertIn("badge-prov-unknown", xss)


if __name__ == "__main__":
    unittest.main()
