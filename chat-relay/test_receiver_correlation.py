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
    RECOVERY_HISTORY_EXHAUSTED_HOLD,
    RECOVERY_HORIZON_EXPIRED_HOLD,
    RECOVERY_POST_DISPATCH_IN_FLIGHT,
    RECOVERY_POST_DISPATCH_PENDING,
    RECOVERY_POST_DISPATCH_TERMINAL,
    RECOVERY_PRE_DISPATCH_ROLLBACK,
    RECOVERY_TOMBSTONED_HOLD,
    STAGE_ACK,
    STAGE_RECEIVED,
    STAGE_REPLY,
    STAGE_START,
    STAGE_TERMINAL,
    ReceiverCorrelationStore,
)
from relay_common import RelayError
from webhook_dedupe import hash_event_id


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
            self.assertEqual(summary["tombstone_count"], 0)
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

    def test_eviction_protects_unresolved_start_and_fails_closed_when_full(self) -> None:
        now = [1_798_260_000.0]

        def clock() -> float:
            now[0] += 1.0
            return now[0]

        # 1) Unresolved older START must survive when a newer fully completed REPLY record exists.
        store = ReceiverCorrelationStore(max_records=2, clock=clock)
        store.record_receipt("evt-inflight")
        store.advance_stage("evt-inflight", STAGE_ACK)
        store.advance_stage("evt-inflight", STAGE_START)

        store.record_receipt("evt-done")
        store.advance_stage("evt-done", STAGE_ACK)
        store.advance_stage("evt-done", STAGE_START)
        store.advance_stage("evt-done", STAGE_TERMINAL, terminal_status="COMPLETED")
        store.advance_stage("evt-done", STAGE_REPLY)

        # Admitting a third event must evict evt-done (REPLY reached), never evt-inflight.
        store.record_receipt("evt-new")
        self.assertIsNotNone(store.get_receipt("evt-inflight"))
        self.assertEqual(store.get_receipt("evt-inflight").stage, STAGE_START)
        self.assertIsNone(store.get_receipt("evt-done"))
        self.assertIsNotNone(store.get_receipt("evt-new"))

        # 2) Store is now full of unresolved records (evt-inflight at START, evt-new at RECEIVED).
        #    Admitting another new event must fail closed without evicting either or mutating state.
        with self.assertRaises(RelayError) as ctx:
            store.record_receipt("evt-overflow")
        self.assertEqual(ctx.exception.code, "CORRELATION_CAPACITY_EXHAUSTED")
        self.assertEqual(store.summary()["record_count"], 2)
        self.assertIsNotNone(store.get_receipt("evt-inflight"))
        self.assertIsNotNone(store.get_receipt("evt-new"))
        self.assertIsNone(store.get_receipt("evt-overflow"))

        # Replaying an already-tracked unresolved event still works at capacity.
        replay = store.record_receipt("evt-inflight")
        self.assertTrue(replay.duplicate)
        self.assertEqual(replay.duplicate_count, 1)

        # 3) Disk-backed store fails closed on overflow without modifying persisted file.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cap.json"
            disk = ReceiverCorrelationStore(path, max_records=1, clock=clock)
            disk.record_receipt("evt-disk-inflight")
            disk.advance_stage("evt-disk-inflight", STAGE_ACK)
            disk.advance_stage("evt-disk-inflight", STAGE_START)
            before = path.read_text(encoding="utf-8")
            with self.assertRaises(RelayError) as ctx:
                disk.record_receipt("evt-disk-overflow")
            self.assertEqual(ctx.exception.code, "CORRELATION_CAPACITY_EXHAUSTED")
            self.assertEqual(path.read_text(encoding="utf-8"), before)
            self.assertEqual(disk.get_receipt("evt-disk-inflight").stage, STAGE_START)

            # Tampered persisted file exceeding max_records with only unresolved records fails closed on reload.
            tampered_doc = json.loads(before)
            d2 = hash_event_id("evt-disk-extra")
            tampered_doc["records"][d2] = {
                "stage": STAGE_RECEIVED,
                "duplicate_count": 0,
                "created_at": now[0] + 10.0,
                "updated_at": now[0] + 10.0,
                "terminal_status": None,
                "stage_times": {STAGE_RECEIVED: now[0] + 10.0},
            }
            path.write_text(json.dumps(tampered_doc), encoding="utf-8")
            if os.name == "posix":
                os.chmod(path, 0o600)
            with self.assertRaises(RelayError) as ctx:
                ReceiverCorrelationStore(path, max_records=1, clock=clock)
            self.assertEqual(ctx.exception.code, "CORRELATION_CAPACITY_EXHAUSTED")

    def test_terminal_awaiting_reply_is_not_evictable(self) -> None:
        now = [1_798_260_000.0]

        def clock() -> float:
            now[0] += 1.0
            return now[0]

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "terminal_hold.json"
            store = ReceiverCorrelationStore(path, max_records=1, clock=clock)
            store.record_receipt("evt-term-only")
            store.advance_stage("evt-term-only", STAGE_ACK)
            store.advance_stage("evt-term-only", STAGE_START)
            store.advance_stage("evt-term-only", STAGE_TERMINAL, terminal_status="COMPLETED")
            before = path.read_text(encoding="utf-8")

            with self.assertRaises(RelayError) as ctx:
                store.record_receipt("evt-second")
            self.assertEqual(ctx.exception.status, 507)
            self.assertEqual(ctx.exception.code, "CORRELATION_CAPACITY_EXHAUSTED")
            self.assertEqual(path.read_text(encoding="utf-8"), before)

            restarted = ReceiverCorrelationStore(path, max_records=1, clock=clock)
            rec = restarted.get_receipt("evt-term-only")
            self.assertIsNotNone(rec)
            self.assertEqual(rec.stage, STAGE_TERMINAL)
            self.assertEqual(restarted.summary()["tombstone_count"], 0)

    def test_evicted_reply_creates_durable_tombstone_and_enforces_replay_horizon(self) -> None:
        now = [1_798_260_000.0]

        def clock() -> float:
            return now[0]

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tombstones.json"
            store = ReceiverCorrelationStore(
                path,
                max_records=1,
                max_tombstones=1,
                tombstone_ttl_s=60.0,
                clock=clock,
            )
            store.record_receipt("evt-first")
            now[0] += 1.0
            store.advance_stage("evt-first", STAGE_ACK)
            now[0] += 1.0
            store.advance_stage("evt-first", STAGE_START)
            now[0] += 1.0
            store.advance_stage("evt-first", STAGE_TERMINAL, terminal_status="COMPLETED")
            now[0] += 1.0
            store.advance_stage("evt-first", STAGE_REPLY)

            # Turnover evicts evt-first into a digest-only tombstone.
            now[0] += 1.0
            store.record_receipt("evt-second")
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn("evt-first", raw)
            self.assertIn(hash_event_id("evt-first"), raw)
            if os.name == "posix":
                mode = stat.S_IMODE(os.stat(path).st_mode)
                self.assertEqual(mode, 0o600)

            # Replaying or advancing tombstoned digest fails closed live and after restart.
            restarted = ReceiverCorrelationStore(
                path,
                max_records=1,
                max_tombstones=1,
                tombstone_ttl_s=60.0,
                clock=clock,
            )
            with self.assertRaises(RelayError) as ctx:
                restarted.record_receipt("evt-first")
            self.assertEqual(ctx.exception.status, 409)
            self.assertEqual(ctx.exception.code, "CORRELATION_REPLAY_TOMBSTONED")

            with self.assertRaises(RelayError) as ctx:
                restarted.advance_stage("evt-first", STAGE_ACK)
            self.assertEqual(ctx.exception.code, "CORRELATION_REPLAY_TOMBSTONED")

            rec_hold = restarted.evaluate_recovery_state("evt-first", sender_dispatched=True)
            self.assertEqual(rec_hold["classification"], RECOVERY_TOMBSTONED_HOLD)
            self.assertFalse(rec_hold["safe_to_rollback"])
            self.assertFalse(rec_hold["safe_to_blind_retry"])
            self.assertEqual(rec_hold["stage"], STAGE_REPLY)
            self.assertEqual(rec_hold["terminal_status"], "COMPLETED")

            # While tombstone is unexpired, evicting another REPLY must fail closed (507).
            now[0] += 1.0
            restarted.advance_stage("evt-second", STAGE_ACK)
            now[0] += 1.0
            restarted.advance_stage("evt-second", STAGE_START)
            now[0] += 1.0
            restarted.advance_stage("evt-second", STAGE_TERMINAL, terminal_status="COMPLETED")
            now[0] += 1.0
            restarted.advance_stage("evt-second", STAGE_REPLY)
            before_tomb_full = path.read_text(encoding="utf-8")

            with self.assertRaises(RelayError) as ctx:
                restarted.record_receipt("evt-third")
            self.assertEqual(ctx.exception.status, 507)
            self.assertEqual(ctx.exception.code, "CORRELATION_TOMBSTONE_CAPACITY_EXHAUSTED")
            self.assertEqual(path.read_text(encoding="utf-8"), before_tomb_full)

            # After TTL expiry, replay still fails closed with explicit horizon-expired code,
            # recovery classifies as expired hold, and expired tombstone may be replaced.
            now[0] += 61.0
            with self.assertRaises(RelayError) as ctx:
                restarted.record_receipt("evt-first")
            self.assertEqual(ctx.exception.status, 409)
            self.assertEqual(ctx.exception.code, "CORRELATION_REPLAY_HORIZON_EXPIRED")

            exp_hold = restarted.evaluate_recovery_state("evt-first", sender_dispatched=False)
            self.assertEqual(exp_hold["classification"], RECOVERY_HORIZON_EXPIRED_HOLD)
            self.assertFalse(exp_hold["safe_to_rollback"])
            self.assertFalse(exp_hold["safe_to_blind_retry"])

            restarted.record_receipt("evt-third")
            self.assertEqual(restarted.summary()["tombstone_count"], 1)
            self.assertIsNotNone(restarted.get_receipt("evt-third"))
            self.assertIsNone(restarted.get_receipt("evt-second"))

    def test_rejects_regressing_stage_timestamps_live_and_on_reload(self) -> None:
        now = [1_798_260_100.0]
        store = ReceiverCorrelationStore(clock=lambda: now[0])
        store.record_receipt("evt-clock")
        now[0] -= 5.0
        with self.assertRaises(RelayError) as ctx:
            store.advance_stage("evt-clock", STAGE_ACK)
        self.assertEqual(ctx.exception.code, "CORRELATION_STAGE_TIMESTAMP_REGRESSION")
        # State remains cleanly at RECEIVED.
        self.assertEqual(store.get_receipt("evt-clock").stage, STAGE_RECEIVED)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "reversed.json"
            digest = hash_event_id("evt-rev-disk")
            payload = {
                "schema": CORRELATION_SCHEMA,
                "updated_at": 1_798_260_110.0,
                "max_records": 10,
                "records": {
                    digest: {
                        "stage": STAGE_START,
                        "duplicate_count": 0,
                        "created_at": 1_798_260_100.0,
                        "updated_at": 1_798_260_110.0,
                        "terminal_status": None,
                        "stage_times": {
                            STAGE_RECEIVED: 1_798_260_100.0,
                            STAGE_ACK: 1_798_260_105.0,
                            STAGE_START: 1_798_260_104.0,
                        },
                    }
                },
            }
            path.write_text(json.dumps(payload), encoding="utf-8")
            if os.name == "posix":
                os.chmod(path, 0o600)
            with self.assertRaises(RelayError) as ctx:
                ReceiverCorrelationStore(path)
            self.assertEqual(ctx.exception.code, "CORRELATION_STAGE_TIMESTAMP_REGRESSION")

    def test_rejects_timestamp_envelope_violations_on_reload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            digest = hash_event_id("evt-env")

            # created_at != RECEIVED stage timestamp.
            bad_created = Path(tmp) / "bad_created.json"
            bad_created.write_text(
                json.dumps({
                    "schema": CORRELATION_SCHEMA,
                    "updated_at": 1_798_260_210.0,
                    "max_records": 10,
                    "records": {
                        digest: {
                            "stage": STAGE_ACK,
                            "duplicate_count": 0,
                            "created_at": 1_798_260_199.0,
                            "updated_at": 1_798_260_210.0,
                            "terminal_status": None,
                            "stage_times": {
                                STAGE_RECEIVED: 1_798_260_200.0,
                                STAGE_ACK: 1_798_260_205.0,
                            },
                        }
                    },
                }),
                encoding="utf-8",
            )
            if os.name == "posix":
                os.chmod(bad_created, 0o600)
            with self.assertRaises(RelayError) as ctx:
                ReceiverCorrelationStore(bad_created)
            self.assertEqual(ctx.exception.code, "CORRELATION_CREATED_AT_MISMATCH")

            # updated_at < latest stage timestamp (ACK).
            bad_updated = Path(tmp) / "bad_updated.json"
            bad_updated.write_text(
                json.dumps({
                    "schema": CORRELATION_SCHEMA,
                    "updated_at": 1_798_260_210.0,
                    "max_records": 10,
                    "records": {
                        digest: {
                            "stage": STAGE_ACK,
                            "duplicate_count": 0,
                            "created_at": 1_798_260_200.0,
                            "updated_at": 1_798_260_204.0,
                            "terminal_status": None,
                            "stage_times": {
                                STAGE_RECEIVED: 1_798_260_200.0,
                                STAGE_ACK: 1_798_260_205.0,
                            },
                        }
                    },
                }),
                encoding="utf-8",
            )
            if os.name == "posix":
                os.chmod(bad_updated, 0o600)
            with self.assertRaises(RelayError) as ctx:
                ReceiverCorrelationStore(bad_updated)
            self.assertEqual(ctx.exception.code, "CORRELATION_UPDATED_AT_REGRESSION")

            # Tombstone with invalid horizon (replay_until < evicted_at) fails closed.
            bad_tomb = Path(tmp) / "bad_tomb.json"
            bad_tomb.write_text(
                json.dumps({
                    "schema": CORRELATION_SCHEMA,
                    "updated_at": 1_798_260_210.0,
                    "max_records": 10,
                    "records": {},
                    "tombstones": {
                        digest: {
                            "evicted_at": 1_798_260_210.0,
                            "replay_until": 1_798_260_200.0,
                            "terminal_status": "COMPLETED",
                        }
                    },
                }),
                encoding="utf-8",
            )
            if os.name == "posix":
                os.chmod(bad_tomb, 0o600)
            with self.assertRaises(RelayError) as ctx:
                ReceiverCorrelationStore(bad_tomb)
            self.assertEqual(ctx.exception.code, "CORRELATION_TOMBSTONE_HORIZON_INVALID")

    def test_rejects_incomplete_or_extra_stage_history_on_reload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            digest = hash_event_id("evt-incomplete")

            # Missing prerequisite RECEIVED/ACK/START for REPLY.
            inc_path = Path(tmp) / "incomplete.json"
            inc_payload = {
                "schema": CORRELATION_SCHEMA,
                "updated_at": 1_798_260_210.0,
                "max_records": 10,
                "records": {
                    digest: {
                        "stage": STAGE_REPLY,
                        "duplicate_count": 0,
                        "created_at": 1_798_260_200.0,
                        "updated_at": 1_798_260_210.0,
                        "terminal_status": "COMPLETED",
                        "stage_times": {
                            STAGE_TERMINAL: 1_798_260_205.0,
                            STAGE_REPLY: 1_798_260_210.0,
                        },
                    }
                },
            }
            inc_path.write_text(json.dumps(inc_payload), encoding="utf-8")
            if os.name == "posix":
                os.chmod(inc_path, 0o600)
            with self.assertRaises(RelayError) as ctx:
                ReceiverCorrelationStore(inc_path)
            self.assertEqual(ctx.exception.code, "CORRELATION_STAGE_HISTORY_INCOMPLETE")

            # Unexpected future stage timestamp recorded ahead of current stage.
            extra_path = Path(tmp) / "extra.json"
            extra_payload = {
                "schema": CORRELATION_SCHEMA,
                "updated_at": 1_798_260_210.0,
                "max_records": 10,
                "records": {
                    digest: {
                        "stage": STAGE_ACK,
                        "duplicate_count": 0,
                        "created_at": 1_798_260_200.0,
                        "updated_at": 1_798_260_210.0,
                        "terminal_status": None,
                        "stage_times": {
                            STAGE_RECEIVED: 1_798_260_200.0,
                            STAGE_ACK: 1_798_260_205.0,
                            STAGE_START: 1_798_260_210.0,
                        },
                    }
                },
            }
            extra_path.write_text(json.dumps(extra_payload), encoding="utf-8")
            if os.name == "posix":
                os.chmod(extra_path, 0o600)
            with self.assertRaises(RelayError) as ctx:
                ReceiverCorrelationStore(extra_path)
            self.assertEqual(ctx.exception.code, "CORRELATION_STAGE_HISTORY_INVALID")


    def test_post_expiry_pruning_fails_closed_and_preserves_duplicate_count(self) -> None:
        now = [1_798_260_300.0]

        def clock() -> float:
            return now[0]

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "post_horizon.json"
            store = ReceiverCorrelationStore(
                path,
                max_records=1,
                max_tombstones=1,
                tombstone_ttl_s=60.0,
                clock=clock,
            )
            # Replay evt-first once so duplicate_count == 1 before eviction.
            r0 = store.record_receipt("evt-first")
            self.assertEqual(r0.duplicate_count, 0)
            r_dup = store.record_receipt("evt-first")
            self.assertEqual(r_dup.duplicate_count, 1)
            for stage, kw in (
                (STAGE_ACK, {}),
                (STAGE_START, {}),
                (STAGE_TERMINAL, {"terminal_status": "COMPLETED"}),
                (STAGE_REPLY, {}),
            ):
                now[0] += 1.0
                store.advance_stage("evt-first", stage, **kw)

            # Evict evt-first into tombstone by admitting evt-second.
            now[0] += 1.0
            store.record_receipt("evt-second")
            restarted = ReceiverCorrelationStore(
                path,
                max_records=1,
                max_tombstones=1,
                tombstone_ttl_s=60.0,
                clock=clock,
            )
            tomb_state = restarted.evaluate_recovery_state("evt-first", sender_dispatched=False)
            self.assertEqual(tomb_state["classification"], RECOVERY_TOMBSTONED_HOLD)
            self.assertEqual(tomb_state["duplicate_count"], 1)
            self.assertEqual(restarted.summary()["tombstone_duplicates"], 1)
            self.assertEqual(restarted.summary()["tombstone_duplicate_count_unknown"], 0)
            self.assertIsNone(restarted.summary()["history_pruned_through"])

            # Complete evt-second through REPLY, advance past evt-first TTL, and admit evt-third
            # so expired evt-first tombstone is pruned durably.
            for stage, kw in (
                (STAGE_ACK, {}),
                (STAGE_START, {}),
                (STAGE_TERMINAL, {"terminal_status": "COMPLETED"}),
                (STAGE_REPLY, {}),
            ):
                now[0] += 1.0
                restarted.advance_stage("evt-second", stage, **kw)
            now[0] += 61.0
            restarted.record_receipt("evt-third")

            # Restart and verify pruned history disposition fails closed for evt-first.
            after_prune = ReceiverCorrelationStore(
                path,
                max_records=1,
                max_tombstones=1,
                tombstone_ttl_s=60.0,
                clock=clock,
            )
            s = after_prune.summary()
            self.assertIsNotNone(s["history_pruned_through"])
            self.assertEqual(s["pruned_tombstone_count"], 1)
            self.assertEqual(s["pruned_duplicate_total"], 1)
            self.assertEqual(s["pruned_duplicate_count_unknown"], 0)

            for dispatched in (False, True):
                rec_state = after_prune.evaluate_recovery_state(
                    "evt-first", sender_dispatched=dispatched
                )
                self.assertEqual(rec_state["classification"], RECOVERY_HISTORY_EXHAUSTED_HOLD)
                self.assertFalse(rec_state["safe_to_rollback"])
                self.assertFalse(rec_state["safe_to_blind_retry"])
                self.assertIsNone(rec_state["duplicate_count"])
                self.assertEqual(rec_state["pruned_tombstone_count"], 1)

            # Re-admitting absent digest without known_new proof fails closed (409).
            with self.assertRaises(RelayError) as ctx:
                after_prune.record_receipt("evt-first")
            self.assertEqual(ctx.exception.status, 409)
            self.assertEqual(ctx.exception.code, "CORRELATION_HISTORY_EXHAUSTED")

            # known_new=True still never bypasses retained tombstones or active records.
            with self.assertRaises(RelayError) as ctx:
                after_prune.record_receipt("evt-second", known_new=True)
            self.assertEqual(ctx.exception.status, 409)
            self.assertEqual(ctx.exception.code, "CORRELATION_REPLAY_TOMBSTONED")

            dup_active = after_prune.record_receipt("evt-third", known_new=True)
            self.assertTrue(dup_active.duplicate)
            self.assertEqual(dup_active.duplicate_count, 1)

            # Explicit known_new=True admits a genuinely new event after completing evt-third.
            for stage, kw in (
                (STAGE_ACK, {}),
                (STAGE_START, {}),
                (STAGE_TERMINAL, {"terminal_status": "COMPLETED"}),
                (STAGE_REPLY, {}),
            ):
                now[0] += 1.0
                after_prune.advance_stage("evt-third", stage, **kw)
            # With max_tombstones=1 still holding unexpired evt-second, evicting evt-third hits 507;
            # advance past evt-second TTL first.
            now[0] += 61.0
            fresh = after_prune.record_receipt("evt-fourth", known_new=True)
            self.assertFalse(fresh.duplicate)
            self.assertEqual(fresh.stage, STAGE_RECEIVED)
            self.assertEqual(after_prune.summary()["pruned_tombstone_count"], 2)

            # Invalid known_new flag rejected.
            with self.assertRaises(RelayError) as ctx:
                after_prune.record_receipt("evt-bad-flag", known_new="yes")  # type: ignore[arg-type]
            self.assertEqual(ctx.exception.code, "INVALID_KNOWN_NEW_FLAG")

    def test_legacy_tombstone_duplicate_count_is_unknown_and_corrupt_pruned_meta_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            digest = hash_event_id("evt-legacy")
            legacy = Path(tmp) / "legacy.json"
            legacy.write_text(
                json.dumps({
                    "schema": CORRELATION_SCHEMA,
                    "updated_at": 1_798_260_400.0,
                    "max_records": 2,
                    "max_tombstones": 2,
                    "tombstone_ttl_s": 60.0,
                    "records": {},
                    "tombstones": {
                        digest: {
                            "evicted_at": 1_798_260_390.0,
                            "replay_until": 1_798_260_450.0,
                            "terminal_status": "COMPLETED",
                        }
                    },
                }),
                encoding="utf-8",
            )
            if os.name == "posix":
                os.chmod(legacy, 0o600)
            store = ReceiverCorrelationStore(legacy, clock=lambda: 1_798_260_400.0)
            state = store.evaluate_recovery_state("evt-legacy", sender_dispatched=False)
            self.assertEqual(state["classification"], RECOVERY_TOMBSTONED_HOLD)
            self.assertIsNone(state["duplicate_count"])
            self.assertEqual(store.summary()["tombstone_duplicate_count_unknown"], 1)

            # pruned_tombstone_count > 0 without history_pruned_through fails closed.
            bad_horizon = Path(tmp) / "bad_horizon.json"
            bad_horizon.write_text(
                json.dumps({
                    "schema": CORRELATION_SCHEMA,
                    "updated_at": 1_798_260_400.0,
                    "records": {},
                    "tombstones": {},
                    "history_pruned_through": None,
                    "pruned_tombstone_count": 1,
                }),
                encoding="utf-8",
            )
            if os.name == "posix":
                os.chmod(bad_horizon, 0o600)
            with self.assertRaises(RelayError) as ctx:
                ReceiverCorrelationStore(bad_horizon)
            self.assertEqual(ctx.exception.code, "CORRELATION_PRUNED_HORIZON_INVALID")

            # pruned_duplicate_count_unknown > pruned_tombstone_count fails closed.
            bad_unknown = Path(tmp) / "bad_unknown.json"
            bad_unknown.write_text(
                json.dumps({
                    "schema": CORRELATION_SCHEMA,
                    "updated_at": 1_798_260_400.0,
                    "records": {},
                    "tombstones": {},
                    "history_pruned_through": 1_798_260_350.0,
                    "pruned_tombstone_count": 1,
                    "pruned_duplicate_count_unknown": 2,
                }),
                encoding="utf-8",
            )
            if os.name == "posix":
                os.chmod(bad_unknown, 0o600)
            with self.assertRaises(RelayError) as ctx:
                ReceiverCorrelationStore(bad_unknown)
            self.assertEqual(ctx.exception.code, "CORRELATION_PRUNED_DUPLICATE_COUNT_INVALID")

    def test_known_new_cannot_bypass_legacy_tombstone_or_prove_pruned_newness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            legacy = Path(tmp) / "legacy_pruned.json"
            digest = hash_event_id("evt-legacy-retained")
            legacy.write_text(
                json.dumps({
                    "schema": CORRELATION_SCHEMA,
                    "updated_at": 1_798_260_400.0,
                    "records": {},
                    "tombstones": {
                        digest: {
                            "evicted_at": 1_798_260_390.0,
                            "replay_until": 1_798_260_450.0,
                            "terminal_status": "COMPLETED",
                        }
                    },
                    "history_pruned_through": 1_798_260_350.0,
                    "pruned_tombstone_count": 1,
                    "pruned_duplicate_total": 0,
                    "pruned_duplicate_count_unknown": 1,
                }),
                encoding="utf-8",
            )
            if os.name == "posix":
                os.chmod(legacy, 0o600)
            store = ReceiverCorrelationStore(legacy, clock=lambda: 1_798_260_400.0)
            # Even with known_new=True, a retained legacy tombstone blocks re-admission.
            with self.assertRaises(RelayError) as ctx:
                store.record_receipt("evt-legacy-retained", known_new=True)
            self.assertEqual(ctx.exception.code, "CORRELATION_REPLAY_TOMBSTONED")
            # Absent ID with pruned history still fails closed when known_new=False.
            with self.assertRaises(RelayError) as ctx:
                store.record_receipt("evt-absent-unknown")
            self.assertEqual(ctx.exception.code, "CORRELATION_HISTORY_EXHAUSTED")
            self.assertEqual(
                store.evaluate_recovery_state("evt-absent-unknown", sender_dispatched=False)["classification"],
                RECOVERY_HISTORY_EXHAUSTED_HOLD,
            )


if __name__ == "__main__":
    unittest.main()
