"""Unit tests for Stage 5 v0 continuity handoff state machine."""
from __future__ import annotations

import copy
import unittest

from durable_mailbox import DurableRefused
from relay import RelayError
from stage3_adapters import (
    STATE_CANCEL_REQUESTED,
    STATE_STARTED,
    STATE_TERMINATED,
    STATE_UNKNOWN_TIMEOUT,
)
from stage5_continuity import (
    CONTINUITY_HANDED_OFF,
    CONTINUITY_PREDECESSOR_RELEASED,
    CONTINUITY_PRIMARY_BLOCKED,
    CONTINUITY_TERMINAL_RESULT,
    Stage5ContinuityCoordinator,
)


class _FakeClock:
    def __init__(self, start: float = 1790001000.0):
        self._now = start

    def __call__(self) -> float:
        self._now += 1.0
        return self._now


class Stage5ContinuityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._secret = b"synthetic-stage5-master-secret-0001"
        self._clock = _FakeClock()
        self._caps = {
            "gm-dot": {"relay_poll", "coord"},
            "gemini": {"relay_poll", "synthetic_exec"},
            "officepc": {"relay_poll", "synthetic_exec"},
            "grokbot": {"relay_poll"},
            "raft-cindy": {"relay_poll"},
        }
        self._coord = Stage5ContinuityCoordinator(
            capabilities=self._caps,
            master_secret=self._secret,
            clock=self._clock,
        )

    def test_blocked_handoff_on_unknown_timeout_cancel_and_active_run(self) -> None:
        for idx, blocking_state in enumerate(
            (STATE_UNKNOWN_TIMEOUT, STATE_CANCEL_REQUESTED, STATE_STARTED)
        ):
            tid = f"task-block-{idx}"
            self._coord.open_task(
                tid, "cand-1", "sha256-scope-a", "gemini", required_capabilities={"synthetic_exec"}
            )
            self._coord.mark_primary_blocked(tid, "quota exhausted")
            with self.assertRaises(RelayError) as ctx:
                self._coord.verify_predecessor_released(
                    tid, blocking_state, no_resume_confirmed=True
                )
            self.assertEqual(ctx.exception.status, 409)
            self.assertEqual(ctx.exception.code, "HANDOFF_PREDECESSOR_ACTIVE")

    def test_never_started_requires_no_resume_confirmation(self) -> None:
        self._coord.open_task("task-ns", "cand-1", "sha256-scope-a", "gemini")
        self._coord.mark_primary_blocked("task-ns", "host offline")
        with self.assertRaises(RelayError) as ctx:
            self._coord.verify_predecessor_released(
                "task-ns", "NEVER_STARTED", no_resume_confirmed=False
            )
        self.assertEqual(ctx.exception.code, "NO_RESUME_REQUIRED")

        released = self._coord.verify_predecessor_released(
            "task-ns", "NEVER_STARTED", no_resume_confirmed=True
        )
        self.assertEqual(released["continuity_state"], CONTINUITY_PREDECESSOR_RELEASED)
        self.assertIsNone(released["active_writer"])

    def test_successful_handoff_same_scope_and_single_terminal_writer(self) -> None:
        self._coord.open_task(
            "task-ok",
            "cand-42",
            "scope-digest-42",
            "gemini",
            required_capabilities={"relay_poll", "synthetic_exec"},
        )
        blocked = self._coord.mark_primary_blocked("task-ok", "rate limit")
        self.assertEqual(blocked["continuity_state"], CONTINUITY_PRIMARY_BLOCKED)

        self._coord.verify_predecessor_released("task-ok", STATE_TERMINATED)

        # Scope mismatch refused
        with self.assertRaises(RelayError) as ctx_scope:
            self._coord.admit_handoff(
                "task-ok",
                "officepc",
                candidate_id="cand-42",
                scope_digest="wrong-scope",
            )
        self.assertEqual(ctx_scope.exception.code, "HANDOFF_SCOPE_MISMATCH")

        # Missing capability refused
        with self.assertRaises(RelayError) as ctx_cap:
            self._coord.admit_handoff(
                "task-ok",
                "grokbot",
                candidate_id="cand-42",
                scope_digest="scope-digest-42",
            )
        self.assertEqual(ctx_cap.exception.code, "CAPABILITY_MISMATCH")

        # Same principal refused
        with self.assertRaises(RelayError) as ctx_same:
            self._coord.admit_handoff(
                "task-ok",
                "gemini",
                candidate_id="cand-42",
                scope_digest="scope-digest-42",
            )
        self.assertEqual(ctx_same.exception.code, "HANDOFF_SAME_PRINCIPAL")

        # Eligible alternate admitted on identical task/candidate/scope
        handed = self._coord.admit_handoff(
            "task-ok",
            "officepc",
            candidate_id="cand-42",
            scope_digest="scope-digest-42",
        )
        self.assertEqual(handed["continuity_state"], CONTINUITY_HANDED_OFF)
        self.assertEqual(handed["active_writer"], "officepc")

        # Old primary writer refused
        with self.assertRaises(RelayError) as ctx_old:
            self._coord.record_terminal_result("task-ok", "gemini", "stale-result")
        self.assertEqual(ctx_old.exception.code, "DUPLICATE_WRITER_REFUSED")

        # Single terminal result recorded by alternate
        done = self._coord.record_terminal_result("task-ok", "officepc", "res-sha256-001")
        self.assertEqual(done["continuity_state"], CONTINUITY_TERMINAL_RESULT)
        self.assertEqual(done["terminal_writer"], "officepc")
        self.assertIsNone(done["active_writer"])

        # Duplicate terminal write refused
        with self.assertRaises(RelayError) as ctx_dup:
            self._coord.record_terminal_result("task-ok", "officepc", "res-sha256-002")
        self.assertEqual(ctx_dup.exception.code, "HANDOFF_ALREADY_TERMINAL")

    def test_unregistered_rejected_and_muse_admitted_handoff(self) -> None:
        self._coord.open_task("task-unk", "cand-1", "scope-1", "gemini")
        self._coord.mark_primary_blocked("task-unk", "capacity")
        self._coord.verify_predecessor_released(
            "task-unk", "NEVER_STARTED", no_resume_confirmed=True
        )
        with self.assertRaises(RelayError):
            self._coord.admit_handoff(
                "task-unk",
                "unregistered-bot",
                candidate_id="cand-1",
                scope_digest="scope-1",
            )
        handed = self._coord.admit_handoff(
            "task-unk",
            "muse",
            candidate_id="cand-1",
            scope_digest="scope-1",
        )
        self.assertEqual(handed["active_writer"], "muse")

    def test_hmac_snapshot_seal_and_tamper_refusal(self) -> None:
        self._coord.open_task("task-seal", "cand-1", "scope-1", "gemini")
        snap = self._coord.snapshot()
        mac = self._coord.seal_snapshot(snap)
        self._coord.verify_snapshot(mac, snap)

        tampered = copy.deepcopy(snap)
        tampered["handoffs"]["task-seal"]["active_writer"] = "grokbot"
        with self.assertRaises(DurableRefused) as ctx:
            self._coord.verify_snapshot(mac, tampered)
        self.assertEqual(ctx.exception.code, "DURABLE_TAMPER")

        with self.assertRaises(DurableRefused):
            self._coord.verify_snapshot("", snap)


if __name__ == "__main__":
    unittest.main()
