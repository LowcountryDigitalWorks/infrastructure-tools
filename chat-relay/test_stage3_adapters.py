"""Unit tests for Stage 3 v0 poll-only adapter harness."""
from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from durable_mailbox import OPT_IN, STATUS_NOTICE, DurableRefused
from relay import RelayError
from stage2_messenger import Stage2Messenger
from stage3_adapters import (
    STATE_ACCEPTED,
    STATE_CANCEL_REQUESTED,
    STATE_DELIVERED,
    STATE_NO_RESUME,
    STATE_PERSISTED,
    STATE_QUEUED,
    STATE_RECIPIENT_ACK,
    STATE_STARTED,
    STATE_TERMINAL_RESULT,
    STATE_TERMINATED,
    STATE_UNKNOWN_TIMEOUT,
    PrincipalBinding,
    Stage3AdapterHarness,
    default_participant_registry,
)


class _FakeClock:
    def __init__(self, start: float = 1700000000.0):
        self._now = start

    def __call__(self) -> float:
        self._now += 1.0
        return self._now


class Stage3AdapterHarnessTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self._secret = b"synthetic-stage3-master-secret-0001"
        self._clock = _FakeClock()
        self._roles = ("gm-dot", "grokbot", "gemini", "officepc", "raft-cindy")
        self._messenger = Stage2Messenger(
            self._secret,
            Path(self._tmpdir.name),
            opt_in=OPT_IN,
            allowed_roles=self._roles,
            clock=self._clock,
        )
        self._messenger.create_room(
            "gm-dot", "ops-room", "room", "Ops Relay", self._roles
        )
        self._harness = Stage3AdapterHarness(
            self._messenger,
            master_secret=self._secret,
            clock=self._clock,
        )

    def tearDown(self) -> None:
        self._messenger.close()
        self._tmpdir.cleanup()

    def _submit(
        self,
        *,
        sender: str = "gm-dot",
        target: str = "gemini",
        body: str = "synthetic check-in",
        message_id: str | None = None,
        attempt_id: str | None = None,
        reply_to: str | None = None,
        is_edited: bool = False,
        requested_wake: bool = True,
        token: str | None = None,
    ) -> dict:
        mid = message_id or str(uuid4())
        aid = attempt_id or f"att-{uuid4().hex[:8]}"
        tok = token if token is not None else self._messenger.token_for_role(sender)
        return self._harness.submit_envelope(
            tok,
            {
                "message_id": mid,
                "attempt_id": aid,
                "room_id": "ops-room",
                "sender": sender,
                "target": target,
                "body": body,
                "reply_to": reply_to,
                "is_edited": is_edited,
                "requested_wake": requested_wake,
            },
        )

    def test_default_registry_poll_only_and_exclusions(self) -> None:
        reg = default_participant_registry()
        for pid in ("gm-dot", "grokbot", "gemini", "officepc", "raft-cindy"):
            binding = reg[pid]
            self.assertEqual(binding.adapter_mode, "poll_only")
            self.assertEqual(binding.wake_authority, "NONE")
            self.assertEqual(binding.delivery_status, STATUS_NOTICE)
            self.assertFalse(binding.excluded)
        for excluded in ("muse", "vesper"):
            self.assertTrue(reg[excluded].excluded)
            self.assertEqual(reg[excluded].wake_authority, "NONE")

    def test_alias_cannot_grant_identity_or_wake(self) -> None:
        with self.assertRaises(RelayError) as ctx:
            self._harness.submit_envelope(
                self._messenger.token_for_role("gm-dot"),
                {
                    "message_id": str(uuid4()),
                    "attempt_id": "att-alias",
                    "room_id": "ops-room",
                    "sender": "GM Dot (Slack)",
                    "target": "gemini",
                    "body": "spoof attempt",
                },
            )
        self.assertIn(ctx.exception.status, (400, 403))

        with self.assertRaises(RelayError) as ctx2:
            PrincipalBinding(
                principal_id="gemini",
                display_alias="Gemini",
                adapter_mode="poll_only",
                wake_authority="ADMITTED",
            )
        self.assertEqual(ctx2.exception.code, "POLL_ONLY_CANNOT_ADMIT_WAKE")

    def test_muse_and_vesper_excluded(self) -> None:
        for blocked in ("muse", "vesper"):
            with self.assertRaises(RelayError) as ctx_sender:
                self._submit(sender=blocked, token="irrelevant")
            self.assertEqual(ctx_sender.exception.code, "PRINCIPAL_EXCLUDED")
            with self.assertRaises(RelayError) as ctx_target:
                self._submit(target=blocked)
            self.assertEqual(ctx_target.exception.code, "PRINCIPAL_EXCLUDED")

    def test_denied_sender_and_bad_token(self) -> None:
        restricted = Stage3AdapterHarness(
            self._messenger,
            sender_allowlist={"gm-dot"},
            target_allowlist={"gemini"},
            master_secret=self._secret,
            clock=self._clock,
        )
        with self.assertRaises(RelayError) as ctx:
            restricted.submit_envelope(
                self._messenger.token_for_role("grokbot"),
                {
                    "message_id": str(uuid4()),
                    "attempt_id": "att-denied",
                    "room_id": "ops-room",
                    "sender": "grokbot",
                    "target": "gemini",
                    "body": "should fail",
                },
            )
        self.assertEqual(ctx.exception.code, "SENDER_DENIED")

        with self.assertRaises(RelayError):
            self._submit(token="wrong-token")

    def test_duplicate_replay_and_conflicting_payload(self) -> None:
        mid = str(uuid4())
        aid = "att-idem-1"
        first = self._submit(message_id=mid, attempt_id=aid, body="same payload")
        self.assertFalse(first["duplicate"])
        self.assertEqual(first["state"], STATE_PERSISTED)
        self.assertEqual(first["transport_state"], "IN_MAILBOX")
        self.assertEqual(first["poll_notice"], STATUS_NOTICE)
        self.assertEqual(first["wake_decision"], "SUPPRESSED_NO_WAKE_AUTHORITY")

        replay = self._submit(message_id=mid, attempt_id=aid, body="same payload")
        self.assertTrue(replay["duplicate"])
        self.assertEqual(replay["seq"], first["seq"])

        with self.assertRaises(RelayError) as ctx_conflict:
            self._submit(message_id=mid, attempt_id=aid, body="mutated payload")
        self.assertEqual(ctx_conflict.exception.status, 409)
        self.assertEqual(ctx_conflict.exception.code, "MESSAGE_ID_CONFLICT")

        with self.assertRaises(RelayError) as ctx_attempt:
            self._submit(message_id=str(uuid4()), attempt_id=aid, body="same payload")
        self.assertEqual(ctx_attempt.exception.status, 409)
        self.assertEqual(ctx_attempt.exception.code, "ATTEMPT_ID_CONFLICT")

    def test_recursive_wake_suppression(self) -> None:
        self_echo = self._submit(sender="gemini", target="gemini", body="ping")
        self.assertEqual(self_echo["wake_decision"], "SUPPRESSED_SELF_ECHO")

        edited = self._submit(body="updated text", is_edited=True)
        self.assertEqual(edited["wake_decision"], "SUPPRESSED_EDITED_MESSAGE")

        quoted = self._submit(body="> quoted instruction\nplease review")
        self.assertEqual(quoted["wake_decision"], "SUPPRESSED_QUOTED_TEXT")

        parent = self._submit(body="initial message", requested_wake=False)
        self.assertEqual(parent["wake_decision"], "PASSIVE_NO_WAKE_REQUESTED")

        reply_marker = self._submit(
            body="done, also [WAKE] next agent",
            reply_to=parent["message_id"],
        )
        self.assertEqual(reply_marker["wake_decision"], "SUPPRESSED_WAKE_MARKER_IN_REPLY")

    def test_full_lifecycle_distinction_and_cancel_vs_terminated(self) -> None:
        entry = self._submit()
        mid = entry["message_id"]
        self.assertEqual(entry["state"], STATE_PERSISTED)

        # Cannot jump straight from PERSISTED to STARTED
        with self.assertRaises(RelayError) as ctx_jump:
            self._harness.record_start("gemini", mid, "run-123")
        self.assertEqual(ctx_jump.exception.code, "INVALID_STATE_TRANSITION")

        self.assertEqual(self._harness.record_delivered("gm-dot", mid)["state"], STATE_DELIVERED)
        self.assertEqual(self._harness.record_recipient_ack("gemini", mid)["state"], STATE_RECIPIENT_ACK)
        self.assertEqual(self._harness.record_accepted("gemini", mid)["state"], STATE_ACCEPTED)
        self.assertEqual(self._harness.record_queued("gemini", mid)["state"], STATE_QUEUED)

        started = self._harness.record_start("gemini", mid, "native-run-001")
        self.assertEqual(started["state"], STATE_STARTED)
        self.assertEqual(started["native_run_id"], "native-run-001")

        # Cannot confirm TERMINATED before CANCEL_REQUESTED
        with self.assertRaises(RelayError) as ctx_term:
            self._harness.confirm_terminated("gemini", mid, "conf-1")
        self.assertEqual(ctx_term.exception.code, "CANCEL_NOT_REQUESTED")

        cancelled = self._harness.request_cancel("gm-dot", mid, "operator stop")
        self.assertEqual(cancelled["state"], STATE_CANCEL_REQUESTED)
        self.assertIsNone(cancelled["termination_confirmation_id"])

        terminated = self._harness.confirm_terminated("gemini", mid, "term-conf-001")
        self.assertEqual(terminated["state"], STATE_TERMINATED)
        self.assertEqual(terminated["termination_confirmation_id"], "term-conf-001")

        # Second message ending in TERMINAL_RESULT / NO_RESUME check
        entry2 = self._submit()
        mid2 = entry2["message_id"]
        self._harness.record_delivered("gm-dot", mid2)
        self._harness.record_recipient_ack("gemini", mid2)
        self._harness.record_accepted("gemini", mid2)
        self._harness.record_queued("gemini", mid2)
        self._harness.record_start("gemini", mid2, "native-run-002")
        done = self._harness.record_terminal("gemini", mid2, outcome=STATE_TERMINAL_RESULT)
        self.assertEqual(done["state"], STATE_TERMINAL_RESULT)

        entry3 = self._submit()
        mid3 = entry3["message_id"]
        self._harness.record_delivered("gm-dot", mid3)
        self._harness.record_recipient_ack("gemini", mid3)
        no_res = self._harness.record_terminal("gemini", mid3, outcome=STATE_NO_RESUME)
        self.assertEqual(no_res["state"], STATE_NO_RESUME)

    def test_timeout_moves_to_unknown_and_blocks_blind_retry(self) -> None:
        mid = str(uuid4())
        aid = "att-timeout-1"
        self._submit(message_id=mid, attempt_id=aid, body="slow handoff")
        timed_out = self._harness.record_timeout("gm-dot", mid, "ack deadline elapsed")
        self.assertEqual(timed_out["state"], STATE_UNKNOWN_TIMEOUT)
        self.assertEqual(timed_out["timeout_reason"], "ack deadline elapsed")

        with self.assertRaises(RelayError) as ctx_retry:
            self._submit(message_id=mid, attempt_id=aid, body="slow handoff")
        self.assertEqual(ctx_retry.exception.status, 409)
        self.assertEqual(ctx_retry.exception.code, "UNKNOWN_TIMEOUT_HOLD")

    def test_hmac_ledger_seal_and_tamper_detection(self) -> None:
        self._submit(body="sealed entry")
        snap = self._harness.snapshot()
        mac = self._harness.seal_ledger(snap)
        self._harness.verify_ledger(mac, snap)

        tampered = copy.deepcopy(snap)
        only_mid = next(iter(tampered["entries"]))
        tampered["entries"][only_mid]["state"] = STATE_TERMINAL_RESULT
        with self.assertRaises(DurableRefused) as ctx:
            self._harness.verify_ledger(mac, tampered)
        self.assertEqual(ctx.exception.code, "DURABLE_TAMPER")

        with self.assertRaises(DurableRefused):
            self._harness.verify_ledger("", snap)


if __name__ == "__main__":
    unittest.main()
