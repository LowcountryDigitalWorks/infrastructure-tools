"""End-to-end backup, restore, audit export (with manifest), and verify tests.

Exercises the full operational round-trip against a temporary synthetic store
with zero secrets and clean TemporaryDirectory teardown:
  backup-rotate -> verify-restore -> export-audit --include-manifest -> verify-audit
"""
from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from durable_mailbox import DurableRefused
from unified_store import UNIFIED_STORE_OPT_IN, UnifiedRelayStore
import unified_store_cli


class TestBackupAuditEndToEnd(unittest.TestCase):
    def _run_cli(self, args: list[str]) -> tuple[int, str]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = unified_store_cli.main(args)
        return rc, buf.getvalue()

    def test_full_backup_restore_export_manifest_verify_round_trip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ldw-relay-e2e-") as tmp:
            base = Path(tmp)
            udir = base / "unified"
            bdir = base / "backups"
            mroot = base / "manifest-src"
            bdir.mkdir(mode=0o700)
            mroot.mkdir(mode=0o700)

            # Synthetic files for deterministic SHA-256 release manifest
            (mroot / "module_a.py").write_text("VALUE = 1\n", encoding="utf-8")
            (mroot / "module_b.py").write_text("VALUE = 2\n", encoding="utf-8")

            # Seed synthetic unified store with deterministic records
            store = UnifiedRelayStore(
                udir,
                unified_store_cli._SYNTHETIC_DEV_KEY,
                opt_in=UNIFIED_STORE_OPT_IN,
            )
            try:
                store.apply_batch(
                    [
                        ("s2_rooms", "pilot-room", {"room_id": "pilot-room", "title": "Pilot"}),
                        ("s2_rooms", "ops-room", {"room_id": "ops-room", "title": "Ops"}),
                    ]
                )
            finally:
                store.close()

            # Pre-seed an old managed snapshot to confirm rotation prunes safely
            stale = bdir / "relay-backup-20240101T000000Z.sqlite"
            stale.write_bytes(b"synthetic-stale")
            sentinel = bdir / "unrelated-note.txt"
            sentinel.write_text("preserve", encoding="utf-8")

            common_args = [
                "--opt-in", UNIFIED_STORE_OPT_IN,
                "--synthetic-dev-key",
                "--unified-dir", str(udir),
            ]

            # 1. backup-rotate
            rc_rot, out_rot = self._run_cli(
                common_args + ["backup-rotate", "--backup-dir", str(bdir), "--keep", "1"]
            )
            self.assertEqual(rc_rot, 0)
            rot = json.loads(out_rot)
            self.assertTrue(rot["ok"])
            self.assertEqual(rot["rotation"]["quick_check"], "ok")
            self.assertEqual(rot["rotation"]["pruned"], [stale.name])
            self.assertFalse(stale.exists())
            self.assertTrue(sentinel.exists())
            retained = rot["rotation"]["retained"]
            self.assertEqual(len(retained), 1)
            latest_backup = bdir / retained[0]
            self.assertTrue(latest_backup.exists())

            # 2. verify-restore
            rc_res, out_res = self._run_cli(
                common_args + ["verify-restore", "--backup", str(latest_backup)]
            )
            self.assertEqual(rc_res, 0)
            res = json.loads(out_res)
            self.assertTrue(res["ok"])
            self.assertTrue(res["restore_drill"]["seal_verified"])

            # 3. export-audit --include-manifest
            bundle_path = base / "audit-bundle.json"
            rc_exp, out_exp = self._run_cli(
                common_args
                + [
                    "export-audit",
                    "--dest", str(bundle_path),
                    "--bundle-id", "e2e-roundtrip-01",
                    "--repo-commit", "270307cda3d64310a8ea89888fd35f880540f919",
                    "--include-manifest",
                    "--manifest-root", str(mroot),
                ]
            )
            self.assertEqual(rc_exp, 0)
            exp = json.loads(out_exp)
            self.assertTrue(exp["ok"])
            self.assertEqual(exp["audit"]["manifest_file_count"], 2)
            self.assertEqual(len(exp["audit"]["manifest_sha256"]), 64)
            self.assertEqual(len(exp["audit"]["bundle_sha256"]), 64)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(bundle_path.stat().st_mode), 0o600)

            bundle_data = json.loads(bundle_path.read_text(encoding="ascii"))
            rel_meta = bundle_data["payload"]["metadata"]["release_manifest"]
            self.assertEqual(rel_meta["manifest_sha256"], exp["audit"]["manifest_sha256"])
            self.assertEqual(rel_meta["file_count"], 2)

            # 4. verify-audit (JSON & table format)
            rc_ver, out_ver = self._run_cli(
                common_args + ["verify-audit", "--bundle", str(bundle_path)]
            )
            self.assertEqual(rc_ver, 0)
            ver = json.loads(out_ver)
            self.assertTrue(ver["ok"])
            self.assertTrue(ver["audit"]["verified"])

            rc_vt, out_vt = self._run_cli(
                ["--format", "table"] + common_args + ["verify-audit", "--bundle", str(bundle_path)]
            )
            self.assertEqual(rc_vt, 0)
            self.assertIn("[OK]", out_vt)
            self.assertIn("Audit Verified", out_vt)

            # 5. Tampered bundle fails verify-audit cleanly
            tampered_path = base / "audit-tampered.json"
            tampered = json.loads(bundle_path.read_text(encoding="ascii"))
            tampered["payload"]["metadata"]["release_manifest"]["file_count"] = 999
            tampered_path.write_text(json.dumps(tampered), encoding="ascii")
            with self.assertRaises(DurableRefused) as ctx:
                self._run_cli(
                    common_args + ["verify-audit", "--bundle", str(tampered_path)]
                )
            self.assertEqual(ctx.exception.code, "DURABLE_TAMPER")


if __name__ == "__main__":
    unittest.main()
