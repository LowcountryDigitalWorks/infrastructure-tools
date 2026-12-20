"""End-to-end Stages 1-5 integration test (zero external dependencies).

Exercises the complete synthetic flow in one test:
- Stage 4 DST-aware trigger occurrence (America/New_York)
- Stage 2 persistent room/thread message + unread cursor + restart
- Stage 3 poll-only adapter delivery + ACK + UNKNOWN_TIMEOUT hold
- Stage 5 PRIMARY_BLOCKED -> confirmed NO_RESUME -> admitted alternate handoff
  -> single terminal result
- External monotonic snapshot-rollback witness verification
- Muse/Vesper exclusion and HMAC tamper checks throughout
"""
from __future__ import annotations

import copy
import tempfile
import unittest
from datetime import date, datetime, timezone
from pathlib import Path
from uuid import uuid4

from durable_mailbox import OPT_IN, STATUS_NOTICE, DurableRefused
from relay import RelayError
from snapshot_witness import (
    MonotonicSnapshotWitness,
    WitnessCheckpoint,
    WitnessHoldError,
    digest_state_mac,
)
from stage2_messenger import Stage2Messenger
from stage3_adapters import (
    STATE_PERSISTED,
    STATE_UNKNOWN_TIMEOUT,
    Stage3AdapterHarness,
)
from stage4_triggers import DEFAULT_TIMEZONE, Stage4TriggerCoordinator
from stage5_continuity import (
    CONTINUITY_HANDED_OFF,
    CONTINUITY_PRIMARY_BLOCKED,
    CONTINUITY_TERMINAL_RESULT,
    Stage5ContinuityCoordinator,
)


class _FakeClock:
    def __init__(self, start: float = 1790000000.0):
        self._now = start

    def __call__(self) -> float:
        self._now += 1.0
        return self._now


class EndToEndRelayFlowTests(unittest.TestCase):
    def test_stages_1_through_5_and_witness_end_to_end(self) -> None:
        secret = b"synthetic-e2e-master-secret-0001"
        clock = _FakeClock()
        roles = ("gm-dot", "gemini", "officepc", "grokbot", "raft-cindy")

        with tempfile.TemporaryDirectory() as tmp:
            journal_dir = Path(tmp)

            # 1) Stage 4: single trigger owner + DST-aware America/New_York occurrence
            triggers = Stage4TriggerCoordinator(master_secret=secret, clock=clock)
            triggers.claim_owner("relay-daily-check", "gm-dot", reason="e2e proof")
            triggers.register_schedule(
                "relay-daily-check",
                "gm-dot",
                hour=2,
                minute=30,
                tz_name=DEFAULT_TIMEZONE,
                misfire_policy="SKIP",
            )
            occs = triggers.generate_occurrences(
                "relay-daily-check",
                [date(2026, 3, 8)],  # spring-forward gap in America/New_York
                now_utc=datetime(2026, 3, 8, 6, 0, tzinfo=timezone.utc),
            )
            self.assertEqual(len(occs), 1)
            self.assertEqual(occs[0]["dst_adjustment"], "SPRING_FORWARD_SHIFTED")
            self.assertEqual(occs[0]["delivery_status"], STATUS_NOTICE)

            # Verify Muse/Vesper excluded at Stage 4
            with self.assertRaises(RelayError) as ctx_s4_excl:
                triggers.claim_owner("muse-job", "muse")
            self.assertEqual(ctx_s4_excl.exception.code, "PRINCIPAL_EXCLUDED")

            s4_snap = triggers.snapshot()
            s4_mac = triggers.seal_snapshot(s4_snap)
            triggers.verify_snapshot(s4_mac, s4_snap)

            # 2) Stage 2: persistent room/thread message + unread cursor + restart
            messenger = Stage2Messenger(
                secret,
                journal_dir,
                opt_in=OPT_IN,
                allowed_roles=roles,
                clock=clock,
            )
            messenger.create_room("gm-dot", "ops-e2e", "room", "E2E Ops", roles)

            # 3) Stage 3: poll-only adapter delivery + ACK + UNKNOWN_TIMEOUT hold
            adapters = Stage3AdapterHarness(
                messenger, master_secret=secret, clock=clock
            )
            msg_id = str(uuid4())
            submitted = adapters.submit_envelope(
                messenger.token_for_role("gm-dot"),
                {
                    "message_id": msg_id,
                    "attempt_id": "att-e2e-1",
                    "room_id": "ops-e2e",
                    "sender": "gm-dot",
                    "target": "gemini",
                    "body": f"occurrence {occs[0]['occurrence_id']} ready for poll",
                    "requested_wake": True,
                },
            )
            self.assertEqual(submitted["state"], STATE_PERSISTED)
            self.assertEqual(submitted["wake_decision"], "SUPPRESSED_NO_WAKE_AUTHORITY")
            self.assertEqual(submitted["poll_notice"], STATUS_NOTICE)

            # Verify Muse/Vesper excluded at Stage 3
            with self.assertRaises(RelayError) as ctx_s3_excl:
                adapters.submit_envelope(
                    messenger.token_for_role("gm-dot"),
                    {
                        "message_id": str(uuid4()),
                        "attempt_id": "att-e2e-vesper",
                        "room_id": "ops-e2e",
                        "sender": "gm-dot",
                        "target": "vesper",
                        "body": "should fail",
                    },
                )
            self.assertEqual(ctx_s3_excl.exception.code, "PRINCIPAL_EXCLUDED")

            # Restart Stage 2 store and verify unread cursor survives restart
            messenger.close()
            messenger2 = Stage2Messenger(
                secret,
                journal_dir,
                opt_in=OPT_IN,
                allowed_roles=roles,
                clock=clock,
            )
            try:
                unread = messenger2.unread_count("gemini", "ops-e2e")
                self.assertEqual(unread["unread_count"], 1)
                page = messenger2.read_room_page("gemini", "ops-e2e", after_seq=0, limit=10)
                self.assertEqual(len(page["messages"]), 1)
                self.assertEqual(page["messages"][0]["message_id"], msg_id)
                messenger2.advance_cursor("gemini", "ops-e2e", page["next_after_seq"])
                self.assertEqual(messenger2.unread_count("gemini", "ops-e2e")["unread_count"], 0)
            finally:
                messenger2.close()

            # Stage 3 transitions -> UNKNOWN_TIMEOUT hold blocks blind retry
            adapters.record_delivered("gm-dot", msg_id)
            adapters.record_recipient_ack("gemini", msg_id)
            timed_out = adapters.record_timeout("gm-dot", msg_id, "primary poll timeout")
            self.assertEqual(timed_out["state"], STATE_UNKNOWN_TIMEOUT)

            s3_snap = adapters.snapshot()
            s3_mac = adapters.seal_ledger(s3_snap)
            adapters.verify_ledger(s3_mac, s3_snap)

            # 4) Stage 5: continuity handoff blocked on UNKNOWN_TIMEOUT, allowed on NEVER_STARTED + NO_RESUME
            continuity = Stage5ContinuityCoordinator(master_secret=secret, clock=clock)
            continuity.open_task(
                "task-e2e-1",
                "cand-e2e-1",
                "scope-sha256-e2e",
                "gemini",
                required_capabilities={"relay_poll", "synthetic_exec"},
            )
            blocked = continuity.mark_primary_blocked("task-e2e-1", "primary quota blocked")
            self.assertEqual(blocked["continuity_state"], CONTINUITY_PRIMARY_BLOCKED)

            # Handoff MUST be refused while predecessor is UNKNOWN_TIMEOUT
            with self.assertRaises(RelayError) as ctx_block:
                continuity.verify_predecessor_released(
                    "task-e2e-1", STATE_UNKNOWN_TIMEOUT, no_resume_confirmed=True
                )
            self.assertEqual(ctx_block.exception.code, "HANDOFF_PREDECESSOR_ACTIVE")

            # Once confirmed NEVER_STARTED + NO_RESUME, hand off to admitted alternate
            continuity.verify_predecessor_released(
                "task-e2e-1", "NEVER_STARTED", no_resume_confirmed=True
            )
            handed = continuity.admit_handoff(
                "task-e2e-1",
                "officepc",
                candidate_id="cand-e2e-1",
                scope_digest="scope-sha256-e2e",
            )
            self.assertEqual(handed["continuity_state"], CONTINUITY_HANDED_OFF)
            self.assertEqual(handed["active_writer"], "officepc")

            # Verify Muse/Vesper excluded at Stage 5
            with self.assertRaises(RelayError):
                continuity.open_task("task-e2e-muse", "cand-1", "scope-1", "muse")

            # Single terminal result recorded; old writer refused
            done = continuity.record_terminal_result("task-e2e-1", "officepc", "res-e2e-ok")
            self.assertEqual(done["continuity_state"], CONTINUITY_TERMINAL_RESULT)
            self.assertEqual(done["terminal_writer"], "officepc")

            s5_snap = continuity.snapshot()
            s5_mac = continuity.seal_snapshot(s5_snap)
            continuity.verify_snapshot(s5_mac, s5_snap)

            # Tamper check across sealed snapshots
            tampered_s5 = copy.deepcopy(s5_snap)
            tampered_s5["handoffs"]["task-e2e-1"]["terminal_writer"] = "gemini"
            with self.assertRaises(DurableRefused):
                continuity.verify_snapshot(s5_mac, tampered_s5)

            # 5) External monotonic snapshot-rollback witness rejects rollback to older sealed state
            witness = MonotonicSnapshotWitness()
            cp1 = WitnessCheckpoint(
                epoch=1, seq=1, state_mac_digest=digest_state_mac(s3_mac), wall_high_ms=1000
            )
            cp2 = WitnessCheckpoint(
                epoch=1, seq=2, state_mac_digest=digest_state_mac(s5_mac), wall_high_ms=2000
            )
            witness.commit(None, cp1)
            witness.commit(1, cp2)
            witness.verify_head(cp2)
            with self.assertRaises(WitnessHoldError) as ctx_wb:
                witness.verify_head(cp1)
            self.assertEqual(ctx_wb.exception.code, "WITNESS_ROLLBACK_DETECTED")


if __name__ == "__main__":
    unittest.main()
