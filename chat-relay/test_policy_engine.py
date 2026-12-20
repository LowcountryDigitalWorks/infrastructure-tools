"""Unit tests for deterministic policy & rate-limit engine."""
from __future__ import annotations

import copy
import unittest
from datetime import datetime
from zoneinfo import ZoneInfo

from durable_mailbox import DurableRefused
from policy_engine import (
    DECISION_ALLOW,
    DECISION_DEFER,
    DECISION_DENY,
    PolicyEngine,
    PolicyRule,
)
from relay import RelayError


class _ManualClock:
    def __init__(self, ts: float):
        self.ts = ts

    def __call__(self) -> float:
        return self.ts


class PolicyEngineTests(unittest.TestCase):
    def test_muse_vesper_excluded_and_allowlists_and_capabilities(self) -> None:
        rule = PolicyRule(
            allowlisted_principals=frozenset({"gm-dot", "gemini"}),
            allowlisted_rooms=frozenset({"ops-room"}),
            required_capabilities={"handoff": frozenset({"continuity:write"})},
            max_payload_bytes=32,
        )
        eng = PolicyEngine(rule, master_secret=b"synthetic-policy-secret-00001")

        with self.assertRaises(RelayError) as ctx_m:
            eng.evaluate(principal_id="muse", room_id="ops-room", payload_bytes=4)
        self.assertEqual(ctx_m.exception.code, "PRINCIPAL_EXCLUDED")

        with self.assertRaises(RelayError) as ctx_v:
            eng.grant_capabilities("vesper", {"continuity:write"})
        self.assertEqual(ctx_v.exception.code, "PRINCIPAL_EXCLUDED")

        self.assertEqual(
            eng.evaluate(principal_id="grokbot", room_id="ops-room", payload_bytes=4)["decision"],
            DECISION_DENY,
        )
        self.assertEqual(
            eng.evaluate(principal_id="gemini", room_id="other-room", payload_bytes=4)["decision"],
            DECISION_DENY,
        )
        # Missing capability
        res_cap = eng.evaluate(
            principal_id="gemini", room_id="ops-room", payload_bytes=4, action="handoff"
        )
        self.assertEqual(res_cap["decision"], DECISION_DENY)
        self.assertEqual(res_cap["reason"], "CAPABILITY_MISSING")

        # Grant capability -> ALLOW
        eng.grant_capabilities("gemini", {"continuity:write"})
        self.assertEqual(
            eng.evaluate(
                principal_id="gemini", room_id="ops-room", payload_bytes=4, action="handoff"
            )["decision"],
            DECISION_ALLOW,
        )

        # Oversized payload -> DENY
        res_big = eng.evaluate(principal_id="gemini", room_id="ops-room", payload_bytes=64)
        self.assertEqual(res_big["reason"], "PAYLOAD_TOO_LARGE")

    def test_sliding_window_burst_and_room_limits(self) -> None:
        clock = _ManualClock(1790000000.0)
        rule = PolicyRule(
            window_seconds=60,
            burst_window_seconds=5,
            max_burst_per_principal=2,
            max_per_principal=3,
            max_per_room=4,
        )
        eng = PolicyEngine(rule, clock=clock)
        self.assertEqual(eng.evaluate(principal_id="gm-dot", room_id="r1", payload_bytes=1)["decision"], DECISION_ALLOW)
        self.assertEqual(eng.evaluate(principal_id="gm-dot", room_id="r1", payload_bytes=1)["decision"], DECISION_ALLOW)
        burst = eng.evaluate(principal_id="gm-dot", room_id="r1", payload_bytes=1)
        self.assertEqual(burst["reason"], "BURST_LIMIT_EXCEEDED")

        # Advance past burst window (still inside 60s window)
        clock.ts += 10.0
        self.assertEqual(eng.evaluate(principal_id="gm-dot", room_id="r1", payload_bytes=1)["decision"], DECISION_ALLOW)
        p_lim = eng.evaluate(principal_id="gm-dot", room_id="r1", payload_bytes=1)
        self.assertEqual(p_lim["reason"], "PRINCIPAL_RATE_LIMITED")

        # Second principal fills room cap (4 total)
        self.assertEqual(eng.evaluate(principal_id="gemini", room_id="r1", payload_bytes=1)["decision"], DECISION_ALLOW)
        r_lim = eng.evaluate(principal_id="gemini", room_id="r1", payload_bytes=1)
        self.assertEqual(r_lim["reason"], "ROOM_RATE_LIMITED")

    def test_dst_aware_quiet_hours_and_hmac_seal(self) -> None:
        ny = ZoneInfo("America/New_York")
        # Overnight quiet hours: 22:00 -> 07:00 America/New_York
        rule = PolicyRule(
            tz_name="America/New_York",
            quiet_start_hour=22,
            quiet_end_hour=7,
            quiet_action=DECISION_DEFER,
        )
        # During EST winter (UTC-5): 23:00 EST
        winter_quiet = datetime(2026, 1, 15, 23, 0, tzinfo=ny).timestamp()
        clock = _ManualClock(winter_quiet)
        eng = PolicyEngine(rule, master_secret=b"synthetic-quiet-secret-0001", clock=clock)
        self.assertEqual(
            eng.evaluate(principal_id="gemini", room_id="r1", payload_bytes=4)["decision"],
            DECISION_DEFER,
        )
        # Urgent bypass allowed
        self.assertEqual(
            eng.evaluate(
                principal_id="gemini", room_id="r1", payload_bytes=4, urgent_bypass_quiet=True
            )["decision"],
            DECISION_ALLOW,
        )

        # During EDT summer (UTC-4): 10:00 EDT -> ALLOW
        clock.ts = datetime(2026, 7, 15, 10, 0, tzinfo=ny).timestamp()
        self.assertEqual(
            eng.evaluate(principal_id="gemini", room_id="r1", payload_bytes=4)["decision"],
            DECISION_ALLOW,
        )

        snap = eng.snapshot()
        mac = eng.seal_snapshot(snap)
        eng.verify_snapshot(mac, snap)
        tampered = copy.deepcopy(snap)
        tampered["decisions"][DECISION_ALLOW] = 999
        with self.assertRaises(DurableRefused):
            eng.verify_snapshot(mac, tampered)


if __name__ == "__main__":
    unittest.main()
