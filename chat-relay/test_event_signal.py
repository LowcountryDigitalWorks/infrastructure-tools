"""Unit tests for opt-in payload-free monotonic event/poke signaler."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from durable_mailbox import STATUS_NOTICE
from event_signal import (
    DECISION_COALESCED,
    DECISION_DEFERRED_RATE_LIMIT,
    DECISION_DUPLICATE_NOOP,
    DECISION_EMIT,
    DECISION_HOLD_UNKNOWN_TIMEOUT,
    DEFAULT_SURFACE_SIGNAL_PROFILES,
    EventSignaler,
    should_wake_from_signal,
    validate_poke,
)
from relay import RelayError


class _FakeClock:
    def __init__(self, start: float = 1_700_000_000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class EventSignalTests(unittest.TestCase):
    def test_validate_poke_rejects_body_or_secrets(self) -> None:
        with self.assertRaises(RelayError) as ctx:
            validate_poke({
                "room_id": "room-1",
                "seq": 1,
                "changed_at": 1_700_000_000.0,
                "event_type": "message_persisted",
                "body": "must never appear in poke",
            })
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(ctx.exception.code, "POKE_PAYLOAD_FORBIDDEN")

        with self.assertRaises(RelayError) as ctx2:
            validate_poke({
                "room_id": "room-1",
                "seq": 1,
                "changed_at": 1_700_000_000.0,
                "event_type": "message_persisted",
                "token": "secret",
            })
        self.assertEqual(ctx2.exception.code, "POKE_PAYLOAD_FORBIDDEN")

    def test_muse_vesper_poll_floors_match_verified_limits(self) -> None:
        for pid in ("muse", "vesper"):
            prof = DEFAULT_SURFACE_SIGNAL_PROFILES[pid]
            self.assertEqual(prof.min_poll_interval_s, 300)
            self.assertEqual(prof.agent_cron_floor_s, 60)
            self.assertEqual(prof.unauth_hook_floor_s, 5)
            self.assertIn("Free-plan", prof.quota_note)

    def test_emit_coalesce_rate_limit_and_monotonic_advance(self) -> None:
        clock = _FakeClock()
        signaler = EventSignaler(clock=clock)

        # First poke emits immediately.
        r1 = signaler.emit("muse", room_id="ldw-ops", seq=1)
        self.assertEqual(r1["decision"], DECISION_EMIT)
        self.assertEqual(r1["wake_authority"], "NONE")
        self.assertEqual(r1["delivery_status"], STATUS_NOTICE)

        # Rapid burst within 10s coalesce window merges without losing seq=2.
        clock.advance(3)
        r2 = signaler.emit("muse", room_id="ldw-ops", seq=2)
        self.assertEqual(r2["decision"], DECISION_COALESCED)
        self.assertEqual(signaler.snapshot()["rooms"]["ldw-ops"]["seq"], 2)

        # After burst window (10s) but before 5m (300s) floor: deferred.
        clock.advance(30)
        r3 = signaler.emit("muse", room_id="ldw-ops", seq=3)
        self.assertEqual(r3["decision"], DECISION_DEFERRED_RATE_LIMIT)
        self.assertEqual(signaler.snapshot()["rooms"]["ldw-ops"]["seq"], 3)
        self.assertAlmostEqual(r3["next_eligible_at"], 1_700_000_300.0)

        # After 5m floor passes: emits again.
        clock.advance(270)
        r4 = signaler.emit("muse", room_id="ldw-ops", seq=4)
        self.assertEqual(r4["decision"], DECISION_EMIT)
        self.assertEqual(r4["seq"], 4)

    def test_duplicate_noop_conflict_and_regression(self) -> None:
        clock = _FakeClock()
        signaler = EventSignaler(clock=clock)

        signaler.emit("gm-dot", room_id="room-a", seq=5, event_type="message_persisted")
        dup = signaler.emit("gm-dot", room_id="room-a", seq=5, event_type="message_persisted")
        self.assertEqual(dup["decision"], DECISION_DUPLICATE_NOOP)
        self.assertTrue(dup["duplicate"])

        with self.assertRaises(RelayError) as conflict_ctx:
            signaler.emit("gm-dot", room_id="room-a", seq=5, event_type="ack_recorded")
        self.assertEqual(conflict_ctx.exception.status, 409)
        self.assertEqual(conflict_ctx.exception.code, "SIGNAL_CONFLICT")

        with self.assertRaises(RelayError) as reg_ctx:
            signaler.emit("gm-dot", room_id="room-a", seq=4, event_type="message_persisted")
        self.assertEqual(reg_ctx.exception.status, 409)
        self.assertEqual(reg_ctx.exception.code, "SIGNAL_SEQ_REGRESSION")

    def test_unknown_timeout_hold_and_explicit_reconcile(self) -> None:
        clock = _FakeClock()
        signaler = EventSignaler(clock=clock)

        signaler.mark_timeout_hold("grokbot", "room-g")
        held = signaler.emit("grokbot", room_id="room-g", seq=1)
        self.assertEqual(held["decision"], DECISION_HOLD_UNKNOWN_TIMEOUT)
        # Room seq still recorded monotonically for read-back reconciliation.
        self.assertEqual(signaler.snapshot()["rooms"]["room-g"]["seq"], 1)

        signaler.clear_timeout_hold("grokbot", "room-g")
        clock.advance(1000)
        resumed = signaler.emit("grokbot", room_id="room-g", seq=2)
        self.assertEqual(resumed["decision"], DECISION_EMIT)

    def test_atomic_signal_json_write_and_should_wake(self) -> None:
        clock = _FakeClock()
        signaler = EventSignaler(clock=clock)
        signaler.emit("muse", room_id="room-z", seq=7, event_type="handoff_ready")

        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "signal.json"
            written = signaler.write_signal_snapshot(out_path)
            self.assertTrue(out_path.exists())
            # No leftover temp files.
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ["signal.json", "signal.json.lock"])

            loaded = json.loads(out_path.read_text(encoding="ascii"))
            self.assertEqual(loaded["etag"], written["etag"])
            self.assertEqual(loaded["wake_authority"], "NONE")
            self.assertEqual(loaded["rooms"]["room-z"]["seq"], 7)

            # Hook saves quota when seq has not advanced.
            self.assertFalse(should_wake_from_signal(7, loaded, "room-z"))
            self.assertFalse(should_wake_from_signal(8, loaded, "room-z"))
            self.assertTrue(should_wake_from_signal(6, loaded, "room-z"))
            self.assertFalse(should_wake_from_signal(0, loaded, "missing-room"))

            # Advancing seq changes ETag.
            clock.advance(400)
            signaler.emit("muse", room_id="room-z", seq=8, event_type="message_persisted")
            written2 = signaler.write_signal_snapshot(out_path)
            self.assertNotEqual(written["etag"], written2["etag"])
            self.assertTrue(should_wake_from_signal(7, written2, "room-z"))



    @unittest.skipUnless(__import__("os").name == "posix", "POSIX symlink test")
    def test_write_signal_snapshot_refuses_symlink(self) -> None:
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            victim = base / "victim.json"
            victim.write_text("original", encoding="ascii")
            link = base / "signal.json"
            link.symlink_to(victim)
            signaler = EventSignaler(clock=lambda: 1700000000.0)
            signaler.emit("muse", room_id="ops", seq=1)
            with self.assertRaises(RelayError) as ctx:
                signaler.write_signal_snapshot(link)
            self.assertEqual(ctx.exception.status, 403)
            self.assertEqual(victim.read_text(encoding="ascii"), "original")


    def test_validate_poke_and_emit_reject_non_finite_and_bool_changed_at(self) -> None:
        from event_signal import compute_snapshot_etag

        for bad_ts in (float("nan"), float("inf"), float("-inf"), True, False, "1700000000"):
            with self.assertRaises(RelayError) as ctx:
                validate_poke({
                    "room_id": "room-1",
                    "seq": 1,
                    "changed_at": bad_ts,
                    "event_type": "message_persisted",
                })
            self.assertEqual(ctx.exception.status, 400)
            self.assertEqual(ctx.exception.code, "INVALID_CHANGED_AT")

        signaler = EventSignaler(clock=lambda: 1_700_000_000.0)
        with self.assertRaises(RelayError) as bool_ctx:
            signaler.emit("muse", room_id="room-1", seq=1, changed_at=True)  # type: ignore[arg-type]
        self.assertEqual(bool_ctx.exception.code, "INVALID_CHANGED_AT")

        bad_clock_signaler = EventSignaler(clock=lambda: float("nan"))
        with self.assertRaises(RelayError) as clk_ctx:
            bad_clock_signaler.emit("muse", room_id="room-1", seq=1)
        self.assertEqual(clk_ctx.exception.code, "INVALID_CLOCK")
        with self.assertRaises(RelayError) as snap_ctx:
            bad_clock_signaler.snapshot()
        self.assertEqual(snap_ctx.exception.code, "INVALID_CLOCK")

        with self.assertRaises(ValueError):
            compute_snapshot_etag({"room-1": {"seq": 1, "changed_at": float("nan"), "event_type": "manual_poke"}})

    def test_emit_recovers_cleanly_from_backward_clock_jump(self) -> None:
        clock = _FakeClock(2_000_000_000.0)
        signaler = EventSignaler(clock=clock)

        r1 = signaler.emit("muse", room_id="room-clk", seq=1)
        self.assertEqual(r1["decision"], DECISION_EMIT)

        # Simulate NTP backward wall-clock jump of 1 hour.
        clock.advance(-3600.0)
        r2 = signaler.emit("muse", room_id="room-clk", seq=2)
        self.assertEqual(r2["decision"], DECISION_DEFERRED_RATE_LIMIT)
        self.assertEqual(r2["next_eligible_at"], 2_000_000_000.0 - 3600.0 + 300.0)
        # Monotonic room seq still advances despite backward clock step.
        self.assertEqual(signaler.snapshot()["rooms"]["room-clk"]["seq"], 2)

        # After one min_interval_s from clamped anchor, emission resumes.
        clock.advance(300.0)
        r3 = signaler.emit("muse", room_id="room-clk", seq=3)
        self.assertEqual(r3["decision"], DECISION_EMIT)
        self.assertEqual(r3["seq"], 3)

if __name__ == "__main__":
    unittest.main()
