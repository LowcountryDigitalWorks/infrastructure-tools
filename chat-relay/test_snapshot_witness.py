"""Unit tests for the optional external monotonic snapshot-rollback witness."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from snapshot_witness import (
    FileBackedSnapshotWitness,
    MonotonicSnapshotWitness,
    WitnessCheckpoint,
    WitnessHoldError,
    digest_state_mac,
)


class SnapshotWitnessTests(unittest.TestCase):
    def test_monotonic_cas_and_whole_db_rollback_detection(self) -> None:
        witness = MonotonicSnapshotWitness()
        self.assertIsNone(witness.head())

        cp1 = WitnessCheckpoint(
            epoch=1,
            seq=1,
            state_mac_digest=digest_state_mac("mac-v1"),
            wall_high_ms=1000,
        )
        witness.commit(None, cp1)
        self.assertEqual(witness.head(), cp1)
        witness.verify_head(cp1)

        cp2 = WitnessCheckpoint(
            epoch=1,
            seq=2,
            state_mac_digest=digest_state_mac("mac-v2"),
            wall_high_ms=2000,
        )
        witness.commit(1, cp2)
        witness.verify_head(cp2)

        # Rolling back to older valid HMAC-sealed snapshot cp1 MUST fail closed.
        with self.assertRaises(WitnessHoldError) as ctx_rb:
            witness.verify_head(cp1)
        self.assertEqual(ctx_rb.exception.code, "WITNESS_ROLLBACK_DETECTED")

        # Stale CAS expected_seq refused.
        cp3 = WitnessCheckpoint(
            epoch=1,
            seq=3,
            state_mac_digest=digest_state_mac("mac-v3"),
            wall_high_ms=3000,
        )
        with self.assertRaises(WitnessHoldError) as ctx_cas:
            witness.commit(1, cp3)
        self.assertEqual(ctx_cas.exception.code, "WITNESS_CAS_MISMATCH")

        # Same seq with different digest refused.
        cp2_fork = WitnessCheckpoint(
            epoch=1,
            seq=2,
            state_mac_digest=digest_state_mac("mac-v2-fork"),
            wall_high_ms=2000,
        )
        with self.assertRaises(WitnessHoldError) as ctx_dig:
            witness.verify_head(cp2_fork)
        self.assertEqual(ctx_dig.exception.code, "WITNESS_DIGEST_MISMATCH")

        # Same seq identical checkpoint is idempotent.
        self.assertEqual(witness.commit(2, cp2), cp2)

    def test_epoch_and_clock_regression_and_unavailability_fail_closed(self) -> None:
        witness = MonotonicSnapshotWitness()
        cp = WitnessCheckpoint(
            epoch=2,
            seq=10,
            state_mac_digest=digest_state_mac("mac-epoch2"),
            wall_high_ms=5000,
        )
        witness.commit(None, cp)

        with self.assertRaises(WitnessHoldError) as ctx_epoch:
            witness.verify_head(
                WitnessCheckpoint(
                    epoch=1,
                    seq=10,
                    state_mac_digest=digest_state_mac("mac-epoch2"),
                    wall_high_ms=5000,
                )
            )
        self.assertEqual(ctx_epoch.exception.code, "WITNESS_EPOCH_REGRESSION")

        with self.assertRaises(WitnessHoldError) as ctx_clock:
            witness.verify_head(
                WitnessCheckpoint(
                    epoch=2,
                    seq=10,
                    state_mac_digest=digest_state_mac("mac-epoch2"),
                    wall_high_ms=4999,
                )
            )
        self.assertEqual(ctx_clock.exception.code, "WITNESS_CLOCK_REGRESSION")

        witness.set_available(False)
        with self.assertRaises(WitnessHoldError) as ctx_unavail:
            witness.verify_head(cp)
        self.assertEqual(ctx_unavail.exception.code, "WITNESS_UNAVAILABLE")

    def test_file_backed_witness_persists_and_refuses_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "witness.json"
            w1 = FileBackedSnapshotWitness(path)
            cp = WitnessCheckpoint(
                epoch=1,
                seq=1,
                state_mac_digest=digest_state_mac("mac-file-1"),
                wall_high_ms=1000,
            )
            w1.commit(None, cp)
            self.assertTrue(path.exists())
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

            # Reopen verifies persisted head with zero secret leakage.
            w2 = FileBackedSnapshotWitness(path)
            self.assertEqual(w2.head(), cp)
            w2.verify_head(cp)

            raw = path.read_text(encoding="ascii")
            self.assertNotIn("mac-file-1", raw)

            # Corrupt file fails closed.
            path.write_text("{bad json", encoding="ascii")
            with self.assertRaises(WitnessHoldError):
                FileBackedSnapshotWitness(path)

    def test_invalid_checkpoint_fields_rejected(self) -> None:
        with self.assertRaises(WitnessHoldError):
            WitnessCheckpoint(epoch=-1, seq=0, state_mac_digest="0" * 64, wall_high_ms=0)
        with self.assertRaises(WitnessHoldError):
            WitnessCheckpoint(epoch=0, seq=0, state_mac_digest="not-hex", wall_high_ms=0)



    @unittest.skipUnless(os.name == "posix", "POSIX symlink test")
    def test_file_backed_witness_refuses_symlink_on_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            victim = base / "victim.json"
            victim.write_text("{}", encoding="ascii")
            link = base / "witness.json"
            link.symlink_to(victim)
            with self.assertRaises(WitnessHoldError):
                FileBackedSnapshotWitness(link)

    def test_file_backed_witness_rejects_non_finite_json_constants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "witness_nan.json"
            for bad_raw in (
                '{"schema":1,"head":{"epoch":1,"seq":1,"state_mac_digest":"' + "a" * 64 + '","wall_high_ms":NaN}}',
                '{"schema":1,"head":{"epoch":1,"seq":1,"state_mac_digest":"' + "a" * 64 + '","wall_high_ms":Infinity}}',
            ):
                path.write_text(bad_raw, encoding="ascii")
                if os.name == "posix":
                    os.chmod(path, 0o600)
                with self.assertRaises(WitnessHoldError) as ctx:
                    FileBackedSnapshotWitness(path)
                self.assertEqual(str(ctx.exception), "WITNESS_INVALID_CHECKPOINT")


if __name__ == "__main__":
    unittest.main()
