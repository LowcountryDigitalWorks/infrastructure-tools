"""DST boundary (`America/New_York`) and concurrent lock/soak stress tests."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
from datetime import date, datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from event_signal import EventSignaler
from relay_observability import RotatingJsonlFileSink
from stage4_triggers import Stage4TriggerCoordinator, resolve_local_schedule_instant


class DstAndSoakStressTests(unittest.TestCase):
    def test_america_new_york_spring_forward_and_fall_back_utc_monotonicity(self) -> None:
        ny = ZoneInfo("America/New_York")

        # 2026 spring-forward gap: 2026-03-08 02:30 does not exist in America/New_York.
        gap_dt = datetime(2026, 3, 8, 2, 30, tzinfo=ny)
        round_trip = gap_dt.astimezone(timezone.utc).astimezone(ny)
        self.assertNotEqual(
            gap_dt.replace(tzinfo=None),
            round_trip.replace(tzinfo=None),
            "Expected spring-forward gap wall-clock time to shift after UTC round-trip",
        )
        # Existing Stage 4 helper must handle spring-forward gap & fall-back deterministically.
        resolved_gap, gap_flag = resolve_local_schedule_instant(date(2026, 3, 8), 2, 30, "America/New_York")
        self.assertIsNotNone(resolved_gap)
        self.assertTrue(bool(gap_flag))

        # 2026 fall-back overlap: 2026-11-01 01:30 occurs twice (fold=0 EDT, fold=1 EST).
        first = datetime(2026, 11, 1, 1, 30, fold=0, tzinfo=ny)
        second = datetime(2026, 11, 1, 1, 30, fold=1, tzinfo=ny)
        first_utc = first.astimezone(timezone.utc)
        second_utc = second.astimezone(timezone.utc)
        self.assertEqual((second_utc - first_utc).total_seconds(), 3600.0)

        # Feed both distinct UTC instants into Stage4TriggerCoordinator with 1800s TTL.
        clock_val = [first_utc.timestamp()]
        coord = Stage4TriggerCoordinator(
            clock=lambda: clock_val[0],
            ingress_sender_allowlist={"eddie"},
            ingress_event_allowlist={"event"},
            event_ttl_s=1800.0,
            max_events=50,
        )
        r1 = coord.ingest_event(
            {
                "event_id": "evt-fallback-edt",
                "event_type": "event",
                "sender": "eddie",
                "target": "gm-dot",
                "responsibility_id": "resp-dst",
                "body": "synthetic fall-back first 01:30 EDT",
            }
        )
        self.assertFalse(r1["duplicate"])

        # Advance to second 01:30 (EST = +3600s UTC); first event must expire under 1800s TTL.
        clock_val[0] = second_utc.timestamp()
        pruned = coord.prune_expired_events()
        self.assertEqual(pruned["pruned"], 1)

        r2 = coord.ingest_event(
            {
                "event_id": "evt-fallback-est",
                "event_type": "event",
                "sender": "eddie",
                "target": "gm-dot",
                "responsibility_id": "resp-dst",
                "body": "synthetic fall-back second 01:30 EST",
            }
        )
        self.assertFalse(r2["duplicate"])

    def test_concurrent_lock_serialized_writers_leave_valid_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            signal_path = base / "signal.json"
            log_path = base / "events.jsonl"
            dedupe_path = base / "dedupe.json"

            sink = RotatingJsonlFileSink(
                log_path,
                max_bytes=8192,
                backup_count=3,
            )
            signaler = EventSignaler()
            coord = Stage4TriggerCoordinator(
                ingress_sender_allowlist={"eddie"},
                ingress_event_allowlist={"event"},
                event_ttl_s=3600.0,
                max_events=500,
            )
            sig_lock = threading.Lock()
            coord_lock = threading.Lock()
            errors: list[Exception] = []
            barrier = threading.Barrier(10)

            def worker(tid: int) -> None:
                try:
                    barrier.wait(timeout=5.0)
                    for i in range(10):
                        seq = i + 1
                        with sig_lock:
                            signaler.emit(
                                "gm-dot",
                                room_id=f"room-soak-{tid}",
                                seq=seq,
                                event_type="message_persisted",
                            )
                            signaler.write_signal_snapshot(signal_path)
                        sink.emit("soak_event", fields={"worker": tid, "seq": seq})
                        with coord_lock:
                            coord.ingest_event(
                                {
                                    "event_id": f"evt-{tid}-{i}",
                                    "event_type": "event",
                                    "sender": "eddie",
                                    "target": "gm-dot",
                                    "responsibility_id": f"resp-soak-{tid}",
                                    "body": f"synthetic soak {tid}-{i}",
                                }
                            )
                            coord.save_dedupe_state(dedupe_path)
                except Exception as exc:  # pragma: no cover - surfaced by assertion below
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(t,)) for t in range(10)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=15.0)
                self.assertFalse(th.is_alive(), "Worker thread timed out under advisory lock")

            self.assertEqual(errors, [])
            sig_data = json.loads(signal_path.read_text(encoding="utf-8"))
            self.assertIn("rooms", sig_data)
            dedupe_data = json.loads(dedupe_path.read_text(encoding="utf-8"))
            self.assertEqual(dedupe_data["schema"], "stage4-dedupe-v1")
            self.assertEqual(len(dedupe_data["entries"]), 100)
            lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertGreater(len(lines), 0)
            for ln in lines:
                parsed = json.loads(ln)
                self.assertEqual(parsed["schema"], "ldw-relay-event-v1")
            leftover_tmp = [p.name for p in base.iterdir() if ".tmp" in p.name]
            self.assertEqual(leftover_tmp, [])


if __name__ == "__main__":
    unittest.main()
