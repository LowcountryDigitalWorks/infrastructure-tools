"""Unit tests for durable receiver correlation & duplicate-count contract."""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from receiver_correlation import (
    CORRELATION_SCHEMA,
    RECOVERY_POST_DISPATCH_IN_FLIGHT,
    RECOVERY_POST_DISPATCH_PENDING,
    RECOVERY_POST_DISPATCH_TERMINAL,
    RECOVERY_PRE_DISPATCH_ROLLBACK,
    STAGE_ACK,
    STAGE_RECEIVED,
    STAGE_REPLY,
    STAGE_START,
    STAGE_TERMINAL,
    ReceiverCorrelationStore,
)
from relay_common import RelayError


class ReceiverCorrelationTests(unittest.TestCase):
    def test_full_lifecycle_duplicate_count_and_restart_persistence(self) -> None:
        now = [1_798_260_000.0]

        def clock() -> float:
            now[0] += 1.0
            return now[0]

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "receiver-correlation.json"
            store = ReceiverCorrelationStore(path, clock=clock)

            r0 = store.record_receipt("evt-liveproof-01")
            self.assertEqual(r0.stage, STAGE_RECEIVED)
            self.assertFalse(r0.duplicate)
            self.assertEqual(r0.duplicate_count, 0)
            self.assertIsNone(r0.terminal_status)

            # Replay increments duplicate_count without changing stage.
            dup1 = store.record_receipt("evt-liveproof-01")
            self.assertTrue(dup1.duplicate)
            self.assertEqual(dup1.stage, STAGE_RECEIVED)
            self.assertEqual(dup1.duplicate_count, 1)

            ack = store.advance_stage("evt-liveproof-01", STAGE_ACK)
            self.assertEqual(ack.stage, STAGE_ACK)
            self.assertEqual(ack.duplicate_count, 1)

            start = store.advance_stage("evt-liveproof-01", STAGE_START)
            self.assertEqual(start.stage, STAGE_START)

            # Simulated restart before terminal completion.
            restarted = ReceiverCorrelationStore(path, clock=clock)
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn("evt-liveproof-01", raw)
            doc = json.loads(raw)
            self.assertEqual(doc["schema"], CORRELATION_SCHEMA)

            dup2 = restarted.record_receipt("evt-liveproof-01")
            self.assertTrue(dup2.duplicate)
            self.assertEqual(dup2.stage, STAGE_START)
            self.assertEqual(dup2.duplicate_count, 2)

            term = restarted.advance_stage("evt-liveproof-01", STAGE_TERMINAL, terminal_status="COMPLETED")
            self.assertEqual(term.stage, STAGE_TERMINAL)
            self.assertEqual(term.terminal_status, "COMPLETED")
            self.assertEqual(term.duplicate_count, 2)

            reply = restarted.advance_stage("evt-liveproof-01", STAGE_REPLY)
            self.assertEqual(reply.stage, STAGE_REPLY)
            self.assertEqual(reply.terminal_status, "COMPLETED")

            summary = restarted.summary()
            self.assertEqual(summary["record_count"], 1)
            self.assertEqual(summary["total_duplicates"], 2)
            self.assertEqual(summary["stage_counts"][STAGE_REPLY], 1)
            self.assertTrue(summary["persisted"])

    def test_rejects_stage_skips_regressions_and_missing_terminal_status(self) -> None:
        store = ReceiverCorrelationStore(clock=lambda: 1_798_260_000.0)
        store.record_receipt("evt-seq-1")

        with self.assertRaises(RelayError) as ctx:
            store.advance_stage("evt-seq-1", STAGE_START)
        self.assertEqual(ctx.exception.code, "CORRELATION_STAGE_SKIP_REFUSED")

        store.advance_stage("evt-seq-1", STAGE_ACK)
        with self.assertRaises(RelayError) as ctx:
            store.advance_stage("evt-seq-1", STAGE_ACK)
        self.assertEqual(ctx.exception.code, "CORRELATION_STAGE_ALREADY_RECORDED")

        store.advance_stage("evt-seq-1", STAGE_START)
        with self.assertRaises(RelayError) as ctx:
            store.advance_stage("evt-seq-1", STAGE_ACK)
        self.assertEqual(ctx.exception.code, "CORRELATION_STAGE_REGRESSION_REFUSED")

        with self.assertRaises(RelayError) as ctx:
            store.advance_stage("evt-seq-1", STAGE_TERMINAL)
        self.assertEqual(ctx.exception.code, "CORRELATION_TERMINAL_STATUS_REQUIRED")

        with self.assertRaises(RelayError) as ctx:
            store.advance_stage("evt-unknown", STAGE_ACK)
        self.assertEqual(ctx.exception.code, "CORRELATION_EVENT_NOT_FOUND")

    def test_recovery_classification_distinguishes_pre_vs_post_dispatch(self) -> None:
        store = ReceiverCorrelationStore(clock=lambda: 1_798_260_000.0)

        pre = store.evaluate_recovery_state("evt-pre", sender_dispatched=False)
        self.assertEqual(pre["classification"], RECOVERY_PRE_DISPATCH_ROLLBACK)
        self.assertTrue(pre["safe_to_rollback"])
        self.assertFalse(pre["safe_to_blind_retry"])

        post_unseen = store.evaluate_recovery_state("evt-post-unseen", sender_dispatched=True)
        self.assertEqual(post_unseen["classification"], RECOVERY_POST_DISPATCH_PENDING)
        self.assertFalse(post_unseen["safe_to_rollback"])
        self.assertFalse(post_unseen["safe_to_blind_retry"])

        store.record_receipt("evt-flow")
        self.assertEqual(
            store.evaluate_recovery_state("evt-flow", sender_dispatched=True)["classification"],
            RECOVERY_POST_DISPATCH_PENDING,
        )
        store.advance_stage("evt-flow", STAGE_ACK)
        store.advance_stage("evt-flow", STAGE_START)
        self.assertEqual(
            store.evaluate_recovery_state("evt-flow", sender_dispatched=True)["classification"],
            RECOVERY_POST_DISPATCH_IN_FLIGHT,
        )
        store.advance_stage("evt-flow", STAGE_TERMINAL, terminal_status="COMPLETED")
        self.assertEqual(
            store.evaluate_recovery_state("evt-flow", sender_dispatched=True)["classification"],
            RECOVERY_POST_DISPATCH_TERMINAL,
        )

    def test_refuses_symlink_widened_permissions_and_bad_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target.json"
            target.write_text("{}", encoding="utf-8")
            link = Path(tmp) / "link.json"
            os.symlink(target, link)
            with self.assertRaises(RelayError) as ctx:
                ReceiverCorrelationStore(link)
            self.assertEqual(ctx.exception.code, "SYMLINK_REFUSED")

            if os.name == "posix":
                wide = Path(tmp) / "wide.json"
                wide.write_text(
                    json.dumps({"schema": CORRELATION_SCHEMA, "records": {}}),
                    encoding="utf-8",
                )
                os.chmod(wide, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP)
                with self.assertRaises(RelayError) as ctx:
                    ReceiverCorrelationStore(wide)
                self.assertEqual(ctx.exception.code, "WIDENED_PERMISSIONS_REFUSED")

            dup = Path(tmp) / "dup.json"
            dup.write_text(
                '{"schema":"crewstew-receiver-correlation-v1","schema":"crewstew-receiver-correlation-v1","records":{}}',
                encoding="utf-8",
            )
            if os.name == "posix":
                os.chmod(dup, 0o600)
            with self.assertRaises(RelayError) as ctx:
                ReceiverCorrelationStore(dup)
            self.assertEqual(ctx.exception.code, "CORRELATION_DUPLICATE_KEY")

            nan_file = Path(tmp) / "nan.json"
            nan_file.write_text(
                '{"schema":"crewstew-receiver-correlation-v1","updated_at":NaN,"records":{}}',
                encoding="utf-8",
            )
            if os.name == "posix":
                os.chmod(nan_file, 0o600)
            with self.assertRaises(RelayError) as ctx:
                ReceiverCorrelationStore(nan_file)
            self.assertEqual(ctx.exception.code, "CORRELATION_NONFINITE_NUMBER")


if __name__ == "__main__":
    unittest.main()
