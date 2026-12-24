"""Real multi-process contention stress tests for LDW Chat Relay.

Spawns separate OS Python subprocesses (not threads) because POSIX
``fcntl.flock`` locks are scoped per open file description across processes.
Verifies:
1. ``advisory_file_lock()`` enforces strict cross-process mutual exclusion on
   persistent ``.lock`` sidecars with zero overlapping critical sections.
2. Concurrent OS processes calling ``EventSignaler.write_signal_snapshot()``
   and ``RotatingJsonlFileSink.emit()`` leave valid JSON/JSONL, intact line
   counts, and zero leftover ``.tmp`` files.
3. Concurrent OS processes writing to ``UnifiedRelayStore`` under
   ``journal_mode=DELETE`` + ``synchronous=EXTRA`` pass read-only
   ``PRAGMA integrity_check;`` with zero corruption or lingering sidecars.
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

CHAT_RELAY_DIR = str(Path(__file__).resolve().parent)


def _spawn_workers(script: str, worker_args: list[list[str]], timeout: float = 30.0) -> None:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{CHAT_RELAY_DIR}{os.pathsep}{existing}" if existing else CHAT_RELAY_DIR
    )
    procs: list[subprocess.Popen[str]] = []
    for args in worker_args:
        procs.append(
            subprocess.Popen(
                [sys.executable, "-c", script, *args],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        )
    failures: list[str] = []
    for idx, p in enumerate(procs):
        out, err = p.communicate(timeout=timeout)
        if p.returncode != 0:
            failures.append(f"worker {idx} rc={p.returncode}: stderr={err!r} stdout={out!r}")
    if failures:
        raise AssertionError("Subprocess worker failures:\n" + "\n".join(failures))


class TestMultiprocessSoak(unittest.TestCase):
    def test_flock_mutual_exclusion_across_subprocesses(self) -> None:
        script = r"""
import json, sys, time
from pathlib import Path
from posix_open_safe import advisory_file_lock

lock_path = Path(sys.argv[1])
counter_path = Path(sys.argv[2])
log_path = Path(sys.argv[3])
worker_id = int(sys.argv[4])
iters = int(sys.argv[5])
go_at = float(sys.argv[6])

while time.time() < go_at:
    time.sleep(0.005)

for i in range(iters):
    with advisory_file_lock(lock_path, timeout_s=10.0):
        cur = int(counter_path.read_text()) if counter_path.exists() else 0
        # Small yield while holding lock to expose any exclusion breach.
        time.sleep(0.004)
        counter_path.write_text(str(cur + 1))
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"w": worker_id, "i": i, "val": cur + 1}) + "\n")
"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            lock_path = base / "shared.lock"
            counter_path = base / "counter.txt"
            log_path = base / "events.jsonl"
            go_at = str(time.time() + 0.35)
            n_workers = 4
            iters = 5
            _spawn_workers(
                script,
                [
                    [str(lock_path), str(counter_path), str(log_path), str(w), str(iters), go_at]
                    for w in range(n_workers)
                ],
            )
            self.assertEqual(int(counter_path.read_text()), n_workers * iters)
            lines = [json.loads(line) for line in log_path.read_text().splitlines() if line]
            self.assertEqual(len(lines), n_workers * iters)
            vals = [row["val"] for row in lines]
            self.assertEqual(vals, list(range(1, n_workers * iters + 1)))

    def test_concurrent_subprocesses_signal_and_rotating_sink(self) -> None:
        script = r"""
import sys, time
from pathlib import Path
from event_signal import EventSignaler
from relay_observability import RotatingJsonlFileSink

sig_path = Path(sys.argv[1])
log_path = Path(sys.argv[2])
worker_id = int(sys.argv[3])
iters = int(sys.argv[4])
go_at = float(sys.argv[5])

signaler = EventSignaler()
sink = RotatingJsonlFileSink(log_path, max_bytes=16384, backup_count=5)

while time.time() < go_at:
    time.sleep(0.005)

for i in range(iters):
    seq = worker_id * 100 + i + 1
    signaler.emit(
        "codex",
        room_id="room-mp",
        seq=seq,
        event_type="message_persisted",
    )
    signaler.write_signal_snapshot(sig_path)
    sink.emit(
        "mp_soak_tick",
        correlation_id=f"cid-w{worker_id}-i{i}",
        fields={"worker": worker_id, "tick": i},
    )
"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            sig_path = base / "signal.json"
            log_path = base / "relay.jsonl"
            go_at = str(time.time() + 0.35)
            n_workers = 4
            iters = 6
            _spawn_workers(
                script,
                [
                    [str(sig_path), str(log_path), str(w), str(iters), go_at]
                    for w in range(n_workers)
                ],
            )

            snap = json.loads(sig_path.read_text(encoding="utf-8"))
            self.assertIn("rooms", snap)
            self.assertIn("room-mp", snap["rooms"])
            self.assertIn("etag", snap)

            # Count valid JSONL rows across active log + any rotated backups.
            total_rows = 0
            for p in sorted(base.glob("relay.jsonl*")):
                if p.name.endswith(".lock"):
                    continue
                for line in p.read_text(encoding="utf-8").splitlines():
                    if not line:
                        continue
                    row = json.loads(line)
                    self.assertEqual(row["event"], "mp_soak_tick")
                    total_rows += 1
            self.assertEqual(total_rows, n_workers * iters)
            self.assertEqual(list(base.glob("*.tmp")), [])

    def test_concurrent_subprocesses_sqlite_unified_store(self) -> None:
        script = r"""
import sys, time
from pathlib import Path
from unified_store import UNIFIED_STORE_OPT_IN, UnifiedRelayStore

db_path = Path(sys.argv[1])
worker_id = int(sys.argv[2])
iters = int(sys.argv[3])
go_at = float(time.time() + 0.0) if len(sys.argv) < 5 else float(sys.argv[4])

while time.time() < go_at:
    time.sleep(0.005)

from posix_open_safe import advisory_file_lock
for i in range(iters):
    rec_id = f"w{worker_id}-i{i}"
    with advisory_file_lock(db_path.with_suffix(".sqlite.lock"), timeout_s=15.0):
        store = UnifiedRelayStore(
            db_path,
            b"mp-soak-synthetic-key-32-bytes!!",
            opt_in=UNIFIED_STORE_OPT_IN,
        )
        try:
            store.apply_batch([
                ("s2_messages", rec_id, {"room_id": "room-mp", "seq": worker_id * 100 + i + 1, "sender": "codex"})
            ])
        finally:
            store.close()
"""
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "unified.sqlite"
            # Pre-initialize schema once before spawning competing writers.
            from unified_store import UNIFIED_STORE_OPT_IN, UnifiedRelayStore

            init_store = UnifiedRelayStore(
                db_path, b"mp-soak-synthetic-key-32-bytes!!", opt_in=UNIFIED_STORE_OPT_IN
            )
            init_store.close()

            go_at = str(time.time() + 0.35)
            n_workers = 4
            iters = 4
            _spawn_workers(
                script,
                [
                    [str(db_path), str(w), str(iters), go_at]
                    for w in range(n_workers)
                ],
            )

            chk_store = UnifiedRelayStore(
                db_path, b"mp-soak-synthetic-key-32-bytes!!", opt_in=UNIFIED_STORE_OPT_IN
            )
            try:
                integrity = chk_store.verify_integrity()
                self.assertTrue(integrity["verified"])
                snap = chk_store.snapshot()
                self.assertEqual(len(snap["tables"]["s2_messages"]), n_workers * iters)
            finally:
                chk_store.close()

            # Verify zero lingering WAL/SHM sidecars under journal_mode=DELETE.
            self.assertFalse((Path(td) / "unified.sqlite-wal").exists())
            self.assertFalse((Path(td) / "unified.sqlite-shm").exists())


if __name__ == "__main__":
    unittest.main()
