"""Unit tests for Stage 4 v0 trigger-owner registry and ingress filter."""
from __future__ import annotations

import copy
import unittest
from datetime import date, datetime, timezone

from durable_mailbox import STATUS_NOTICE, DurableRefused
from relay import RelayError
from stage4_triggers import (
    DEFAULT_TIMEZONE,
    Stage4TriggerCoordinator,
    resolve_local_schedule_instant,
)


class _FakeClock:
    def __init__(self, start: float = 1790000000.0):
        self._now = start

    def __call__(self) -> float:
        self._now += 1.0
        return self._now


class Stage4TriggerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._secret = b"synthetic-stage4-master-secret-0001"
        self._clock = _FakeClock()
        self._coord = Stage4TriggerCoordinator(
            master_secret=self._secret,
            clock=self._clock,
        )

    def test_single_trigger_owner_conflict_and_release(self) -> None:
        first = self._coord.claim_owner("daily-digest", "gm-dot", reason="initial owner")
        self.assertTrue(first["active"])
        self.assertFalse(first["duplicate"])

        # Same owner replay is idempotent
        replay = self._coord.claim_owner("daily-digest", "gm-dot")
        self.assertTrue(replay["duplicate"])

        # Competing active owner refused with 409 TRIGGER_OWNER_CONFLICT
        with self.assertRaises(RelayError) as ctx:
            self._coord.claim_owner("daily-digest", "grokbot")
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, "TRIGGER_OWNER_CONFLICT")

        # Lifted principals admitted as poll-only; unregistered refused
        for lifted in ("muse", "vesper", "codex"):
            rec = self._coord.claim_owner(f"lifted-{lifted}-job", lifted)
            self.assertTrue(rec["active"])
        with self.assertRaises(RelayError):
            self._coord.claim_owner("other-job", "unregistered-bot")

        # Release allows handoff to a new single owner
        self._coord.release_owner("daily-digest", "gm-dot", reason="handoff")
        reassigned = self._coord.claim_owner("daily-digest", "gemini")
        self.assertEqual(reassigned["owner_principal_id"], "gemini")
        self.assertTrue(reassigned["active"])

    def test_dst_spring_forward_and_fall_back_america_new_york(self) -> None:
        # 2026-03-08 02:30 America/New_York is in the spring-forward gap.
        spring_utc, spring_tag = resolve_local_schedule_instant(
            date(2026, 3, 8), 2, 30, DEFAULT_TIMEZONE
        )
        self.assertEqual(spring_tag, "SPRING_FORWARD_SHIFTED")
        self.assertEqual(spring_utc, datetime(2026, 3, 8, 7, 0, tzinfo=timezone.utc))

        # 2026-11-01 01:30 America/New_York is in the fall-back overlap.
        fall_utc, fall_tag = resolve_local_schedule_instant(
            date(2026, 11, 1), 1, 30, DEFAULT_TIMEZONE
        )
        self.assertEqual(fall_tag, "FALL_BACK_FIRST_FOLD")
        self.assertEqual(fall_utc, datetime(2026, 11, 1, 5, 30, tzinfo=timezone.utc))

        # Regular winter morning
        std_utc, std_tag = resolve_local_schedule_instant(
            date(2026, 12, 20), 9, 0, DEFAULT_TIMEZONE
        )
        self.assertEqual(std_tag, "EXACT")
        self.assertEqual(std_utc, datetime(2026, 12, 20, 14, 0, tzinfo=timezone.utc))

    def test_schedule_duplicate_misfire_and_disable_cancel(self) -> None:
        self._coord.claim_owner("heartbeat", "gm-dot")
        self._coord.register_schedule(
            "heartbeat",
            "gm-dot",
            hour=9,
            minute=0,
            tz_name=DEFAULT_TIMEZONE,
            misfire_policy="FIRE_ONCE_LATEST",
        )
        dates = [date(2026, 12, 18), date(2026, 12, 19), date(2026, 12, 20)]
        now_utc = datetime(2026, 12, 19, 15, 0, tzinfo=timezone.utc)
        first = self._coord.generate_occurrences("heartbeat", dates, now_utc=now_utc)
        self.assertEqual([o["state"] for o in first], ["MISFIRED_SKIPPED", "DUE", "SCHEDULED"])
        self.assertTrue(all(o["delivery_status"] == STATUS_NOTICE for o in first))

        # Re-running returns deterministic duplicate IDs
        second = self._coord.generate_occurrences("heartbeat", dates, now_utc=now_utc)
        self.assertTrue(all(o["duplicate"] for o in second))
        self.assertEqual(
            [o["occurrence_id"] for o in first],
            [o["occurrence_id"] for o in second],
        )

        # Cancel single occurrence
        cancelled = self._coord.cancel_occurrence(first[2]["occurrence_id"], "gm-dot")
        self.assertEqual(cancelled["state"], "CANCELLED")

        # Disable stops new generation
        self._coord.disable_schedule("heartbeat", "gm-dot")
        self.assertEqual(
            self._coord.generate_occurrences("heartbeat", [date(2026, 12, 21)]),
            [],
        )

    def test_ingress_allowlists_dedup_and_recursive_wake_suppression(self) -> None:
        coord = Stage4TriggerCoordinator(
            ingress_sender_allowlist={"gm-dot", "alerts@example.com"},
            ingress_event_allowlist={"webhook", "email"},
            master_secret=self._secret,
            clock=self._clock,
        )
        # Denied sender
        with self.assertRaises(RelayError) as ctx_sender:
            coord.ingest_event(
                {
                    "event_id": "evt-1",
                    "event_type": "email",
                    "sender": "stranger@example.com",
                    "target": "gemini",
                    "responsibility_id": "ops-inbox",
                    "body": "hello",
                }
            )
        self.assertEqual(ctx_sender.exception.code, "INGRESS_SENDER_DENIED")

        # Denied event type
        with self.assertRaises(RelayError) as ctx_type:
            coord.ingest_event(
                {
                    "event_id": "evt-2",
                    "event_type": "event",
                    "sender": "gm-dot",
                    "target": "gemini",
                    "responsibility_id": "ops-inbox",
                    "body": "hello",
                }
            )
        self.assertEqual(ctx_type.exception.code, "INGRESS_EVENT_DENIED")

        # Excluded principal
        with self.assertRaises(RelayError) as ctx_unk:
            coord.ingest_event(
                {
                    "event_id": "evt-3",
                    "event_type": "webhook",
                    "sender": "unregistered-bot",
                    "target": "gemini",
                    "responsibility_id": "ops-inbox",
                    "body": "hello",
                }
            )
        self.assertEqual(ctx_unk.exception.status, 403)

        # Valid event + duplicate + conflict
        ev = {
            "event_id": "evt-ok-1",
            "event_type": "webhook",
            "sender": "gm-dot",
            "target": "gemini",
            "responsibility_id": "ops-inbox",
            "body": "build complete",
            "requested_wake": True,
        }
        first = coord.ingest_event(ev)
        self.assertFalse(first["duplicate"])
        self.assertEqual(first["wake_decision"], "SUPPRESSED_NO_WAKE_AUTHORITY")
        self.assertEqual(first["delivery_status"], STATUS_NOTICE)

        replay = coord.ingest_event(ev)
        self.assertTrue(replay["duplicate"])

        with self.assertRaises(RelayError) as ctx_conf:
            coord.ingest_event({**ev, "body": "mutated body"})
        self.assertEqual(ctx_conf.exception.status, 409)
        self.assertEqual(ctx_conf.exception.code, "EVENT_ID_CONFLICT")

        # Quoted text triggers recursive-wake suppression
        quoted = coord.ingest_event(
            {
                "event_id": "evt-quote-1",
                "event_type": "email",
                "sender": "alerts@example.com",
                "target": "gemini",
                "responsibility_id": "ops-inbox",
                "body": "> previous email\nfollow up",
                "requested_wake": True,
            }
        )
        self.assertEqual(quoted["wake_decision"], "SUPPRESSED_QUOTED_TEXT")

    def test_hmac_snapshot_seal_and_tamper_refusal(self) -> None:
        self._coord.claim_owner("daily-digest", "gm-dot")
        snap = self._coord.snapshot()
        mac = self._coord.seal_snapshot(snap)
        self._coord.verify_snapshot(mac, snap)

        tampered = copy.deepcopy(snap)
        tampered["owners"]["daily-digest"]["owner_principal_id"] = "grokbot"
        with self.assertRaises(DurableRefused) as ctx:
            self._coord.verify_snapshot(mac, tampered)
        self.assertEqual(ctx.exception.code, "DURABLE_TAMPER")

        with self.assertRaises(DurableRefused):
            self._coord.verify_snapshot("", snap)


if __name__ == "__main__":
    unittest.main()


class TestStage4DedupeReleaseO(unittest.TestCase):
    def test_dedupe_persistence_and_ttl_pruning(self):
        import json
        import tempfile
        from pathlib import Path
        from relay import RelayError

        now = [1000.0]
        c1 = Stage4TriggerCoordinator(clock=lambda: now[0], event_ttl_s=60.0, max_events=5)
        evt = {
            "event_id": "evt-persist-1",
            "event_type": "webhook",
            "sender": "gm-dot",
            "target": "gemini",
            "responsibility_id": "resp-o",
            "body": "synthetic event body",
        }
        r1 = c1.ingest_event(evt)
        self.assertFalse(r1["duplicate"])

        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "dedupe.json"
            saved = c1.save_dedupe_state(state_path)
            self.assertEqual(saved["saved"], 1)
            raw = state_path.read_text(encoding="ascii")
            self.assertNotIn("synthetic event body", raw)
            parsed = json.loads(raw)
            self.assertEqual(parsed["schema"], "stage4-dedupe-v1")

            c2 = Stage4TriggerCoordinator(clock=lambda: now[0], event_ttl_s=60.0, max_events=5)
            loaded = c2.load_dedupe_state(state_path)
            self.assertEqual(loaded["loaded"], 1)
            r2 = c2.ingest_event(evt)
            self.assertTrue(r2["duplicate"])

            tampered = dict(evt, body="different body")
            with self.assertRaises(RelayError) as ctx:
                c2.ingest_event(tampered)
            self.assertEqual(ctx.exception.status, 409)

            now[0] = 1070.0
            pruned = c2.prune_expired_events()
            self.assertEqual(pruned["pruned"], 1)
            self.assertEqual(pruned["remaining"], 0)
