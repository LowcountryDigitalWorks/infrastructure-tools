"""Unit tests for bounded HMAC-sealed dead-letter queue."""
from __future__ import annotations

import copy
import unittest

from dead_letter import (
    DLQ_STATE_DEAD_LETTERED,
    DLQ_STATE_REPLAY_APPROVED,
    DLQ_STATE_RESOLVED,
    DLQ_STATE_RETRY_WAIT,
    DeadLetterQueue,
    compute_backoff_delay_s,
)
from durable_mailbox import DurableRefused
from relay import RelayError


class _FakeClock:
    def __init__(self, start: float = 1790002000.0):
        self._now = start

    def __call__(self) -> float:
        self._now += 1.0
        return self._now


class DeadLetterQueueTests(unittest.TestCase):
    def test_retry_cap_dead_letter_and_manual_replay_gate(self) -> None:
        dlq = DeadLetterQueue(
            max_retries=2,
            max_items=2,
            master_secret=b"synthetic-dlq-secret-0001",
            clock=_FakeClock(),
        )
        r1 = dlq.record_failure("msg-a", "gemini", "timeout 1")
        self.assertEqual(r1["state"], DLQ_STATE_RETRY_WAIT)
        self.assertEqual(r1["attempts"], 1)

        # Cannot approve manual replay before reaching DEAD_LETTERED
        with self.assertRaises(RelayError) as ctx_early:
            dlq.approve_manual_replay("msg-a", "eddie")
        self.assertEqual(ctx_early.exception.code, "MANUAL_REPLAY_NOT_ALLOWED")

        r2 = dlq.record_failure("msg-a", "gemini", "timeout 2")
        self.assertEqual(r2["state"], DLQ_STATE_DEAD_LETTERED)
        self.assertEqual(r2["attempts"], 2)

        # Blind retry after DEAD_LETTERED is refused
        with self.assertRaises(RelayError) as ctx_exh:
            dlq.record_failure("msg-a", "gemini", "blind retry")
        self.assertEqual(ctx_exh.exception.code, "DEAD_LETTER_RETRY_EXHAUSTED")

        # Explicit owner approval transitions to REPLAY_APPROVED
        approved = dlq.approve_manual_replay("msg-a", "eddie", note="manual retry ok")
        self.assertEqual(approved["state"], DLQ_STATE_REPLAY_APPROVED)
        self.assertEqual(approved["owner_replay_approver"], "eddie")

        resolved = dlq.mark_resolved("msg-a", "completed after replay")
        self.assertEqual(resolved["state"], DLQ_STATE_RESOLVED)
        self.assertIsNone(resolved["next_retry_at"])
        self.assertEqual(resolved["last_backoff_s"], 0.0)

    def test_capacity_bound_and_hmac_tamper_detection(self) -> None:
        dlq = DeadLetterQueue(
            max_retries=1,
            max_items=1,
            master_secret=b"synthetic-dlq-secret-0002",
            clock=_FakeClock(),
        )
        dlq.record_failure("msg-1", "gemini", "timeout")
        with self.assertRaises(RelayError) as ctx_full:
            dlq.record_failure("msg-2", "gemini", "timeout")
        self.assertEqual(ctx_full.exception.status, 429)
        self.assertEqual(ctx_full.exception.code, "DEAD_LETTER_FULL")

        self.assertEqual(dlq.counts()[DLQ_STATE_DEAD_LETTERED], 1)

        snap = dlq.snapshot()
        mac = dlq.seal_snapshot(snap)
        dlq.verify_snapshot(mac, snap)

        tampered = copy.deepcopy(snap)
        tampered["items"]["msg-1"]["state"] = DLQ_STATE_RESOLVED
        with self.assertRaises(DurableRefused):
            dlq.verify_snapshot(mac, tampered)


    def test_backoff_with_jitter_bounds_and_metadata(self) -> None:
        self.assertEqual(compute_backoff_delay_s(1, base_s=5.0, cap_s=30.0, jitter_ratio=0.0), 5.0)
        self.assertEqual(compute_backoff_delay_s(2, base_s=5.0, cap_s=30.0, jitter_ratio=0.0), 10.0)
        self.assertEqual(compute_backoff_delay_s(10, base_s=5.0, cap_s=30.0, jitter_ratio=0.0), 30.0)
        low = compute_backoff_delay_s(2, base_s=10.0, cap_s=100.0, jitter_ratio=0.25, jitter_sample=0.0)
        high = compute_backoff_delay_s(2, base_s=10.0, cap_s=100.0, jitter_ratio=0.25, jitter_sample=1.0)
        self.assertEqual(low, 15.0)
        self.assertEqual(high, 25.0)

        dlq = DeadLetterQueue(max_retries=3, master_secret=b"synthetic-dlq-secret-0003", clock=_FakeClock())
        r1 = dlq.record_failure("msg-b", "gemini", "timeout")
        self.assertGreater(r1["last_backoff_s"], 0.0)
        self.assertIsNotNone(r1["next_retry_at"])
        resolved_b = dlq.mark_resolved("msg-b", "cleared while waiting")
        self.assertEqual(resolved_b["state"], DLQ_STATE_RESOLVED)
        self.assertIsNone(resolved_b["next_retry_at"])
        self.assertEqual(resolved_b["last_backoff_s"], 0.0)
        for bad_val in (float("nan"), float("inf"), True):
            with self.assertRaises(RelayError):
                compute_backoff_delay_s(1, base_s=bad_val)
            with self.assertRaises(RelayError):
                compute_backoff_delay_s(1, base_s=5.0, cap_s=bad_val)
        with self.assertRaises(RelayError) as ctx_note:
            dlq.approve_manual_replay("msg-b", "eddie", note=123)  # type: ignore[arg-type]
        self.assertEqual(ctx_note.exception.code, "INVALID_APPROVAL_NOTE")

if __name__ == "__main__":
    unittest.main()


class TestDeadLetterReleaseO(unittest.TestCase):
    def test_quarantine_summary_and_prune_resolved(self):
        now = [1000.0]
        dlq = DeadLetterQueue(max_retries=2, max_items=4, clock=lambda: now[0])
        dlq.record_failure("m-old", "gm-dot", "timeout")
        dlq.mark_resolved("m-old", "manually reconciled")
        now[0] = 1050.0
        dlq.record_failure("m-dead", "gm-dot", "timeout")
        dlq.record_failure("m-dead", "gm-dot", "timeout")
        now[0] = 1100.0
        summary = dlq.quarantine_summary()
        self.assertEqual(summary["counts"]["total"], 2)
        self.assertEqual(summary["counts"]["DEAD_LETTERED"], 1)
        self.assertEqual(summary["oldest_dead_letter_age_s"], 50.0)
        self.assertFalse(summary["full"])
        listed = dlq.list_items(state="DEAD_LETTERED", limit=10)
        self.assertEqual([r["message_id"] for r in listed], ["m-dead"])
        pruned = dlq.prune_resolved(max_age_s=60.0)
        self.assertEqual(pruned["pruned"], 1)
        self.assertEqual(pruned["remaining"], 1)
        self.assertEqual(dlq.get_item("m-dead")["state"], "DEAD_LETTERED")
