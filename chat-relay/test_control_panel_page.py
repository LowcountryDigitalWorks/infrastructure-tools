"""Unit tests for standalone zero-JS CrewStew control_panel_page."""
from __future__ import annotations

import unittest

import control_panel_page as cpp
import receiver_correlation as rc


class TestControlPanelPage(unittest.TestCase):
    def test_csp_is_strict_and_zero_js(self) -> None:
        self.assertIn("default-src 'none'", cpp.CONTROL_PANEL_CSP)
        self.assertIn("frame-ancestors 'none'", cpp.CONTROL_PANEL_CSP)
        self.assertIn("form-action 'none'", cpp.CONTROL_PANEL_CSP)
        self.assertNotIn("script-src", cpp.CONTROL_PANEL_CSP)

        page = cpp.render_control_panel_page()
        self.assertNotIn("<script", page.lower())
        self.assertIn("<!doctype html>", page.lower())
        self.assertIn("class='skip-link' href='#main'", page)
        self.assertIn("<main id='main' tabindex='-1'>", page)
        self.assertIn("Read-only snapshot", page)
        self.assertIn("min-height:44px", cpp.CONTROL_PANEL_PAGE_CSS)
        self.assertIn("overflow-wrap:anywhere", cpp.CONTROL_PANEL_PAGE_CSS)
        self.assertEqual(
            cpp.CONTROL_PANEL_PAGE_CSS.count("{"),
            cpp.CONTROL_PANEL_PAGE_CSS.count("}"),
        )

    def test_renders_all_eight_exact_recovery_states_with_guidance(self) -> None:
        expected_states = (
            rc.RECOVERY_PRE_DISPATCH_ROLLBACK,
            rc.RECOVERY_POST_DISPATCH_PENDING,
            rc.RECOVERY_POST_DISPATCH_IN_FLIGHT,
            rc.RECOVERY_POST_DISPATCH_TERMINAL,
            rc.RECOVERY_POST_DISPATCH_UNCERTAIN,
            rc.RECOVERY_TOMBSTONED_HOLD,
            rc.RECOVERY_HORIZON_EXPIRED_HOLD,
            rc.RECOVERY_HISTORY_EXHAUSTED_HOLD,
        )
        self.assertEqual(cpp.RECOVERY_STATES, expected_states)
        page = cpp.render_control_panel_page(
            recovery={
                "active_state": rc.RECOVERY_POST_DISPATCH_UNCERTAIN,
                "counts": {st: idx for idx, st in enumerate(expected_states)},
            },
            disclosure_open=True,
        )
        for st in expected_states:
            with self.subTest(state=st):
                self.assertIn(st, page)
        self.assertIn("not implied as success", page)
        self.assertIn("authenticated monotonic evidence", page)
        self.assertIn("authenticated durable admission authority", page)
        self.assertIn("Tracked states", page)
        self.assertIn(">28<", page)

    def test_redacts_secrets_and_supports_receiver_endpoint_camelcase(self) -> None:
        secret_values = (
            "tok_secret_value_abc",
            "ref_secret_value_def",
            "cli_secret_value_ghi",
            "sha256_hash_value_jkl",
            "hmac_sig_value_mno",
            "pkce_verifier_value_pqr",
        )
        page = cpp.render_control_panel_page(
            receiver={
                "status": "OK",
                "ready": True,
                "enabled": True,
                "readinessMode": "receipt_only",
                "mode": "loopback_only",
                "wake_authority": "NONE",
                "counters": {
                    "acceptedTotal": 12,
                    "duplicatesTotal": 3,
                    "rejectedTotal": 1,
                },
                "correlation": {
                    "tombstoneCount": 4,
                    "totalDuplicates": 3,
                },
                "history_exhausted": False,
                "last_stage": "ACK",
                "hmac_secret": "hmac_sig_value_mno",
                "access_token": "tok_secret_value_abc",
            },
            oauth={
                "enabled": False,
                "pkce_s256_required": True,
                "storage_mode": "hash_only",
                "active_client_count": 2,
                "active_session_count": 1,
                "refresh_reuse_alerts": 0,
                "revoked_count": 0,
                "refresh_token": "ref_secret_value_def",
                "client_secret": "cli_secret_value_ghi",
                "token_hash": "sha256_hash_value_jkl",
                "code_verifier": "pkce_verifier_value_pqr",
            },
        )
        self.assertIn("12", page)
        self.assertIn("hash_only", page)
        self.assertIn("badge-stage-ack", page)
        for secret in secret_values:
            with self.subTest(secret=secret):
                self.assertNotIn(secret, page)

    def test_escapes_xss_and_rejects_bool_or_negative_counters(self) -> None:
        xss = "<script>alert(1)</script>"
        page = cpp.render_control_panel_page(
            receiver={"mode": xss, "accepted_count": True, "rejected_count": -5},
            oauth={"storage_mode": xss},
            recovery={"active_state": xss},
            title=xss,
            heading=xss,
        )
        self.assertNotIn(xss, page)
        self.assertNotIn("<script", page.lower())
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn(">Accepted</span><span class='crewstew-v'>True", page)
        self.assertNotIn(">-5<", page)



    def test_unknown_on_missing_or_invalid_snapshots_and_headers_helper(self) -> None:
        page = cpp.render_control_panel_page(
            receiver={"status": "BOGUS", "ready": "yes", "mode": "public"},
            oauth={"enabled": "true", "storage_mode": "plaintext"},
            recovery={"active_state": "NOT_A_STATE"},
        )
        self.assertIn("UNKNOWN", page)
        self.assertNotIn("BOGUS", page)
        self.assertNotIn("plaintext", page)
        self.assertNotIn("NOT_A_STATE", page)
        self.assertNotIn("wake_authority: NONE", page)

        hdrs = cpp.control_panel_headers()
        self.assertEqual(hdrs["Content-Security-Policy"], cpp.CONTROL_PANEL_CSP)
        self.assertEqual(hdrs["Cache-Control"], "no-store")
        self.assertEqual(hdrs["X-Content-Type-Options"], "nosniff")


    def test_contradictory_ready_snapshots_render_unknown_and_accurate_labels(self) -> None:
        page = cpp.render_control_panel_page(
            receiver={"status": "OK", "ready": True, "enabled": False, "persisted": True},
            oauth={
                "status": "OK",
                "ready": True,
                "enabled": True,
                "persisted": False,
                "indexStats": {
                    "registered_clients": 2,
                    "unrevoked_families": 0,
                    "retained_unrevoked_families": 1,
                    "revoked_families": 1,
                    "total_families": 1,
                    "reuse_revoked_families": 1,
                },
                "counters": {"revocationsTotal": 3},
            },
        )
        self.assertEqual(page.count(">UNKNOWN</span>"), 2)
        self.assertIn("Registered clients", page)
        self.assertNotIn("Live sessions", page)
        self.assertIn("Retained unrevoked families", page)
        self.assertIn("UNKNOWN (contradiction)", page)
        self.assertNotIn(">Ready</span><span class='crewstew-v'>True", page)
        self.assertIn("Revoked families", page)
        self.assertIn("Retained families", page)
        self.assertIn("Revocations (process)", page)


class TestTR460FreshnessFraming(unittest.TestCase):
    def test_last_accepted_fresh_stale_and_unknown_age(self) -> None:
        fresh = cpp.render_control_panel_section(
            receiver={"status": "OK", "ready": True, "enabled": True, "persisted": True, "lastAcceptedAt": 1000.0},
            observed_at=1060.0,
            stale_after_s=3600.0,
        )
        self.assertIn("fresh, 60s ago", fresh)

        stale = cpp.render_control_panel_section(
            receiver={"status": "OK", "ready": True, "enabled": True, "persisted": True, "lastAcceptedAt": 1000.0},
            observed_at=5000.0,
            stale_after_s=3600.0,
        )
        self.assertIn("stale, 4000s ago", stale)

        unknown = cpp.render_control_panel_section(
            receiver={"status": "OK", "ready": True, "enabled": True, "persisted": True, "lastAcceptedAt": 1000.0},
        )
        self.assertIn("age unknown", unknown)

        future = cpp.render_control_panel_section(
            receiver={"status": "OK", "ready": True, "enabled": True, "persisted": True, "lastAcceptedAt": 2000.0},
            observed_at=1000.0,
            stale_after_s=3600.0,
        )
        self.assertIn("future timestamp", future)
        self.assertIn("clock skew +1000s", future)
        self.assertNotIn("fresh", future)

    def test_lineage_bound_and_degraded_contradictions_and_snapshot_age(self) -> None:
        unbound = cpp.render_control_panel_section(
            receiver={"status": "OK", "ready": True, "enabled": True, "persisted": True, "lineageBound": False},
        )
        self.assertIn("UNKNOWN (contradiction)", unbound)

        degraded_ready = cpp.render_control_panel_section(
            receiver={"status": "DEGRADED", "ready": True, "enabled": True, "persisted": True},
        )
        self.assertIn("UNKNOWN (contradiction)", degraded_ready)

        snap = cpp.render_control_panel_section(
            receiver={
                "status": "OK",
                "ready": True,
                "enabled": True,
                "persisted": True,
                "observedAt": 1000.0,
                "lastAcceptedAt": 995.0,
            },
            observed_at=5000.0,
            stale_after_s=3600.0,
        )
        self.assertIn("Snapshot age", snap)
        self.assertIn("stale, 4000s ago", snap)
        self.assertIn("Last accepted", snap)


    def test_recovery_guide_count_origin_provenance_and_replay_panel(self) -> None:
        page = cpp.render_control_panel_page(
            receiver={
                "status": "OK",
                "ready": True,
                "enabled": True,
                "persisted": True,
                "reconciliationKeyScope": "SEPARATE_SECRET",
                "reconciliationVerified": True,
                "roomId": "pilot-room",
                "lineageEpoch": "epoch-1",
                "ledgerIdPrefix": "abc123def456",
            },
            recent_events=[
                {
                    "stage": "REPLY",
                    "reconciliationKeyScope": "SEPARATE_SECRET",
                    "reconciliationVerified": True,
                    "duplicateCount": 1,
                    "idempotentReplay": True,
                    "reconciledBy": "gm-dot",
                },
                {
                    "stage": "TERMINAL",
                    "reconciliationKeyScope": "LEGACY_UNKNOWN",
                    "reconciliationVerified": False,
                    "reconciliationUnverifiedLegacy": True,
                    "duplicateCount": 0,
                    "reconciledBy": "<script>alert(1)</script>",
                },
            ],
            disclosure_open=True,
        )
        self.assertIn("Recovery State Guidance (8 states)", page)
        self.assertNotIn("Recovery State Guidance (7 states)", page)
        self.assertIn("Reconciliation key scope", page)
        self.assertIn("badge-prov-verified", page)
        self.assertIn("badge-prov-legacy", page)
        self.assertIn("pilot-room", page)
        self.assertIn("epoch-1", page)
        self.assertIn("abc123def456", page)
        self.assertIn("Replay &amp; Provenance Preview — caller-supplied (2 events)", page)
        self.assertIn("not a live authenticated server event projection", page.lower())
        self.assertIn("Event Ref", page)
        self.assertIn("Event Time", page)
        self.assertIn("Origin Label", page)
        self.assertIn("1 (replay)", page)
        self.assertIn("gm-dot", page)
        self.assertIn("unverified", page)
        self.assertNotIn("<script", page.lower())
        self.assertIn("role='region' aria-label='Preview of correlation and replay provenance'", page)

    def test_configured_key_scope_never_green_and_no_live_projection_preview(self) -> None:
        # Live-shaped status_payload with configuredReconciliationKeyScope only
        page = cpp.render_control_panel_page(
            receiver={
                "status": "OK",
                "ready": True,
                "enabled": True,
                "configuredReconciliationKeyScope": "SEPARATE_SECRET",
                "reconciliationKeyScope": "SEPARATE_SECRET",
                "roomId": "pilot-room",
            },
            recent_events=[],
            disclosure_open=True,
        )
        self.assertIn("Configured key scope", page)
        self.assertIn("badge-prov-configured", page)
        self.assertIn("SEPARATE_SECRET (configured)", page)
        page_body = page.split("</style>", 1)[1]
        self.assertNotIn("badge-prov-verified", page_body)
        self.assertIn("Replay &amp; Provenance Preview (no live projection)", page)

        # Free-form arbitrary origin string is not treated as trusted
        preview = cpp.render_control_panel_page(
            receiver={"status": "OK", "reconciliationKeyScope": "SEPARATE_SECRET"},
            recent_events=[
                {
                    "eventRef": "evt_abc12345",
                    "stage": "ACK",
                    "reconciliationKeyScope": "SEPARATE_SECRET",
                    "reconciliationVerified": True,
                    "reconciledBy": "custom-untrusted-host.evil",
                    "eventAt": 1766400000,
                }
            ],
            disclosure_open=True,
        )
        self.assertIn("evt_abc12345", preview)
        self.assertIn("badge-prov-verified", preview)
        self.assertNotIn("custom-untrusted-host.evil", preview)
        self.assertIn("unverified", preview)


if __name__ == "__main__":
    unittest.main()
