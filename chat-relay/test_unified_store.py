"""Unit tests for opt-in single-SQLite unified store & dry-run parity verifier."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from durable_mailbox import DurableRefused
from relay import RelayError
from snapshot_witness import FileBackedSnapshotWitness
from stage2_messenger import OPT_IN as STAGE2_OPT_IN, Stage2Messenger
from unified_store import (
    UNIFIED_STORE_OPT_IN,
    UnifiedRelayStore,
    verify_legacy_parity,
)


class UnifiedStoreTests(unittest.TestCase):
    def test_requires_explicit_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RelayError) as ctx:
                UnifiedRelayStore(
                    Path(tmp) / "u",
                    b"synthetic-unified-secret-00000001",
                    opt_in="NO",
                )
            self.assertEqual(ctx.exception.code, "UNIFIED_STORE_NOT_OPTED_IN")

    def test_atomic_cross_stage_batch_seal_tamper_and_witness_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            udir = base / "unified"
            witness_path = base / "witness.json"
            secret = b"synthetic-unified-secret-00000002"
            witness = FileBackedSnapshotWitness(witness_path)

            store = UnifiedRelayStore(
                udir,
                secret,
                opt_in=UNIFIED_STORE_OPT_IN,
                witness=witness,
                clock=lambda: 1790000100.0,
            )
            try:
                res = store.apply_batch(
                    [
                        ("dm_messages", "dm-1", {"body": "hello"}),
                        ("s2_rooms", "room-1", {"title": "Ops"}),
                        ("s2_messages", "msg-1", {"room_id": "room-1", "body": "hi"}),
                        ("s3_lifecycle", "lc-1", {"state": "PERSISTED"}),
                        ("s4_triggers", "tr-1", {"owner": "gm-dot"}),
                        ("s5_handoffs", "ho-1", {"status": "PENDING"}),
                        ("dead_letters", "dl-1", {"reason": "UNKNOWN_TIMEOUT"}),
                    ]
                )
                self.assertEqual(res["seq"], 1)
                self.assertEqual(res["count"], 7)
                self.assertEqual(store.get_record("s4_triggers", "tr-1")["owner"], "gm-dot")
                self.assertTrue(store.verify_integrity()["verified"])
            finally:
                store.close()

            # Tamper directly in SQLite -> fail-closed DURABLE_TAMPER
            db_path = udir / "unified_relay.sqlite"
            raw = sqlite3.connect(str(db_path))
            try:
                raw.execute("UPDATE s4_triggers SET payload_json='{\"owner\":\"evil\"}' WHERE record_id='tr-1'")
                raw.commit()
            finally:
                raw.close()

            from unittest.mock import patch
            with patch.object(UnifiedRelayStore, "close", autospec=True, wraps=UnifiedRelayStore.close) as close_spy:
                with self.assertRaises(DurableRefused) as ctx_t:
                    UnifiedRelayStore(udir, secret, opt_in=UNIFIED_STORE_OPT_IN)
                self.assertEqual(ctx_t.exception.code, "DURABLE_TAMPER")
                self.assertEqual(close_spy.call_count, 1)

    def test_read_only_parity_verifier_never_mutates_legacy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            s2_dir = base / "s2"
            s2_dir.mkdir(mode=0o700)
            secret = b"synthetic-parity-secret-00000003"
            messenger = Stage2Messenger(secret, s2_dir, opt_in=STAGE2_OPT_IN, allowed_roles=("gm-dot", "gemini"))
            try:
                messenger.create_room("gm-dot", "ops-1", "room", "Ops", ["gm-dot", "gemini"])
                messenger.post_message(
                    "gm-dot",
                    {
                        "message_id": "00000000-0000-4000-8000-000000000101",
                        "room_id": "ops-1",
                        "sender": "gm-dot",
                        "body": "synthetic parity message",
                    },
                )
            finally:
                messenger.close()

            s2_db = s2_dir / "stage2_messenger.sqlite"
            before_bytes = s2_db.read_bytes()

            udir = base / "unified"
            store = UnifiedRelayStore(udir, secret, opt_in=UNIFIED_STORE_OPT_IN)
            try:
                # Initially empty -> parity mismatch reported honestly
                mismatch = verify_legacy_parity(
                    legacy_journal_path=None,
                    legacy_stage2_path=s2_db,
                    unified_store=store,
                )
                self.assertFalse(mismatch["parity_ok"])
                self.assertEqual(mismatch["stage2_room_count"], 1)
                self.assertEqual(mismatch["stage2_message_count"], 1)

                # Populate matching unified rows -> parity_ok=True
                store.apply_batch(
                    [
                        ("s2_rooms", "ops-1", {"room_id": "ops-1"}),
                        ("s2_messages", "00000000-0000-4000-8000-000000000101", {"room_id": "ops-1"}),
                    ]
                )
                ok = verify_legacy_parity(
                    legacy_journal_path=None,
                    legacy_stage2_path=s2_db,
                    unified_store=store,
                )
                self.assertTrue(ok["parity_ok"])
                self.assertFalse(ok["legacy_files_mutated"])
            finally:
                store.close()

            self.assertEqual(s2_db.read_bytes(), before_bytes)



    def test_compact_and_verify_and_backup_to(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            store = UnifiedRelayStore(
                base / "store",
                b"m" * 32,
                opt_in=UNIFIED_STORE_OPT_IN,
                clock=lambda: 1700000000.0,
            )
            try:
                store.apply_batch([
                    ("dm_messages", "msg-1", {"body": "synthetic hello"}),
                    ("s2_rooms", "ops", {"title": "Ops"}),
                ])
                report = store.compact_and_verify()
                self.assertTrue(report["integrity_ok"])
                self.assertTrue(report["verified"])
                self.assertEqual(report["sidecars_present"], [])
                self.assertEqual(report["seq"], 1)

                backup = base / "backups" / "unified_backup.sqlite"
                bak_report = store.backup_to(backup)
                self.assertTrue(bak_report["integrity_ok"])
                self.assertEqual(bak_report["sidecars_present"], [])
                self.assertTrue(backup.exists())

                with self.assertRaises(RelayError) as ctx:
                    store.backup_to(backup)
                self.assertEqual(ctx.exception.status, 409)
            finally:
                store.close()

if __name__ == "__main__":
    unittest.main()


class TestRestoreDrillReleaseP(unittest.TestCase):
    def test_verify_backup_restore_drill_with_dedupe_and_witness(self):
        import tempfile
        from pathlib import Path
        from snapshot_witness import FileBackedSnapshotWitness
        from stage4_triggers import Stage4TriggerCoordinator
        from unified_store import (
            UNIFIED_STORE_OPT_IN,
            UnifiedRelayStore,
            verify_backup_restore_drill,
        )

        secret = b"synthetic-restore-drill-secret-01"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            wit_path = base / "witness.json"
            wit = FileBackedSnapshotWitness(wit_path)
            udir = base / "unified"
            store = UnifiedRelayStore(udir, secret, opt_in=UNIFIED_STORE_OPT_IN, witness=wit)
            try:
                store.apply_batch([
                    ("s2_rooms", "ops-p", {"room_id": "ops-p"}),
                    ("s2_cursors", "gm-dot:ops-p", {"next_after_seq": 1}),
                    ("s2_messages", "msg-p-1", {"room_id": "ops-p", "seq": 1}),
                ])
                backup_path = base / "backup.sqlite"
                binfo = store.backup_to(backup_path)
                self.assertTrue(binfo["integrity_ok"])
            finally:
                store.close()

            dedupe_path = base / "dedupe.json"
            coord = Stage4TriggerCoordinator(master_secret=secret)
            coord.ingest_event({
                "event_id": "evt-p-1",
                "event_type": "webhook",
                "sender": "gm-dot",
                "target": "gemini",
                "responsibility_id": "resp-p",
                "body": "synthetic payload",
            })
            coord.save_dedupe_state(dedupe_path)

            report = verify_backup_restore_drill(
                backup_path,
                secret,
                opt_in=UNIFIED_STORE_OPT_IN,
                witness_path=wit_path,
                expected_counts={"s2_rooms": 1, "s2_cursors": 1, "s2_messages": 1},
                dedupe_state_path=dedupe_path,
            )
            self.assertTrue(report["ok"])
            self.assertTrue(report["sqlite_integrity_ok"])
            self.assertTrue(report["seal_verified"])
            self.assertTrue(report["witness_checked"])
            self.assertFalse(report["backup_mutated"])
            self.assertEqual(report["dedupe_state"]["loaded"], 1)
            self.assertEqual(report["sidecars_present"], [])
