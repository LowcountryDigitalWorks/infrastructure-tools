"""Unit tests for `unified_store_cli.py`."""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from relay import RelayError
from stage2_messenger import OPT_IN as STAGE2_OPT_IN, Stage2Messenger
from unified_store import UNIFIED_STORE_OPT_IN, UnifiedRelayStore
import unified_store_cli


class UnifiedStoreCliTests(unittest.TestCase):
    def test_requires_opt_in_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RelayError) as ctx:
                unified_store_cli.main(
                    [
                        "--synthetic-dev-key",
                        "--unified-dir",
                        str(Path(tmp) / "u"),
                        "status",
                    ]
                )
            self.assertEqual(ctx.exception.code, "UNIFIED_STORE_NOT_OPTED_IN")

    def test_status_verify_integrity_and_read_only_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            s2_dir = base / "s2"
            s2_dir.mkdir(mode=0o700)
            secret = unified_store_cli._SYNTHETIC_DEV_KEY

            messenger = Stage2Messenger(secret, s2_dir, opt_in=STAGE2_OPT_IN, allowed_roles=("gm-dot", "gemini"))
            try:
                messenger.create_room("gm-dot", "ops-1", "room", "Ops", ["gm-dot", "gemini"])
            finally:
                messenger.close()
            s2_db = s2_dir / "stage2_messenger.sqlite"
            before_bytes = s2_db.read_bytes()

            udir = base / "unified"
            wit_file = base / "witness.json"
            store = UnifiedRelayStore(udir, secret, opt_in=UNIFIED_STORE_OPT_IN)
            store.close()

            # Mismatch exit code 1 before population
            buf_mm = io.StringIO()
            with redirect_stdout(buf_mm):
                rc_mm = unified_store_cli.main(
                    [
                        "--opt-in",
                        UNIFIED_STORE_OPT_IN,
                        "--synthetic-dev-key",
                        "--unified-dir",
                        str(udir),
                        "verify-parity",
                        "--legacy-stage2",
                        str(s2_db),
                    ]
                )
            self.assertEqual(rc_mm, 1)
            self.assertFalse(json.loads(buf_mm.getvalue())["ok"])

            # Populate matching unified row & verify status, integrity, parity
            store = UnifiedRelayStore(udir, secret, opt_in=UNIFIED_STORE_OPT_IN)
            try:
                store.apply_batch([("s2_rooms", "ops-1", {"room_id": "ops-1"})])
            finally:
                store.close()

            buf_st = io.StringIO()
            with redirect_stdout(buf_st):
                rc_st = unified_store_cli.main(
                    [
                        "--opt-in",
                        UNIFIED_STORE_OPT_IN,
                        "--synthetic-dev-key",
                        "--unified-dir",
                        str(udir),
                        "status",
                    ]
                )
            self.assertEqual(rc_st, 0)
            st_data = json.loads(buf_st.getvalue())
            self.assertEqual(st_data["seq"], 1)
            self.assertEqual(st_data["table_counts"]["s2_rooms"], 1)

            buf_int = io.StringIO()
            with redirect_stdout(buf_int):
                rc_int = unified_store_cli.main(
                    [
                        "--opt-in",
                        UNIFIED_STORE_OPT_IN,
                        "--synthetic-dev-key",
                        "--unified-dir",
                        str(udir),
                        "--witness-file",
                        str(wit_file),
                        "verify-integrity",
                    ]
                )
            self.assertEqual(rc_int, 0)
            self.assertTrue(json.loads(buf_int.getvalue())["integrity"]["verified"])

            buf_ok = io.StringIO()
            with redirect_stdout(buf_ok):
                rc_ok = unified_store_cli.main(
                    [
                        "--opt-in",
                        UNIFIED_STORE_OPT_IN,
                        "--synthetic-dev-key",
                        "--unified-dir",
                        str(udir),
                        "verify-parity",
                        "--legacy-stage2",
                        str(s2_db),
                    ]
                )
            self.assertEqual(rc_ok, 0)
            ok_data = json.loads(buf_ok.getvalue())
            self.assertTrue(ok_data["ok"])
            self.assertFalse(ok_data["report"]["legacy_files_mutated"])
            self.assertEqual(s2_db.read_bytes(), before_bytes)


    def test_cli_format_table_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = unified_store_cli.main(
                    [
                        "--format",
                        "table",
                        "--opt-in",
                        UNIFIED_STORE_OPT_IN,
                        "--unified-dir",
                        tmp,
                        "--synthetic-dev-key",
                        "status",
                    ]
                )
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("[OK]", out)
            self.assertIn("LDW Relay Unified Store CLI", out)
            self.assertIn("Exit codes:", unified_store_cli.build_parser().epilog or "")


if __name__ == "__main__":
    unittest.main()


class TestUnifiedStoreCliReleaseO(unittest.TestCase):
    def test_compact_and_backup_cli(self):
        import io
        import json
        import tempfile
        from contextlib import redirect_stdout
        from pathlib import Path
        from unified_store import UNIFIED_STORE_OPT_IN
        from unified_store_cli import main as cli_main

        with tempfile.TemporaryDirectory() as tmp:
            udir = Path(tmp) / "u"
            bpath = Path(tmp) / "backup.sqlite"

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main([
                    "--opt-in", UNIFIED_STORE_OPT_IN,
                    "--synthetic-dev-key",
                    "--unified-dir", str(udir),
                    "compact",
                ])
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertTrue(out["ok"])
            self.assertTrue(out["compact"]["integrity_ok"])
            self.assertEqual(out["compact"]["sidecars_present"], [])
            self.assertEqual(len(out["correlation_id"]), 32)

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_main([
                    "--opt-in", UNIFIED_STORE_OPT_IN,
                    "--synthetic-dev-key",
                    "--unified-dir", str(udir),
                    "backup",
                    "--dest", str(bpath),
                ])
            self.assertEqual(rc2, 0)
            out2 = json.loads(buf2.getvalue())
            self.assertTrue(out2["ok"])
            self.assertTrue(out2["backup"]["integrity_ok"])
            self.assertTrue(bpath.exists())

    def test_verify_restore_cli(self):
        import io
        import json
        import tempfile
        from contextlib import redirect_stdout
        from pathlib import Path
        from unified_store import UNIFIED_STORE_OPT_IN
        from unified_store_cli import main as cli_main

        with tempfile.TemporaryDirectory() as tmp:
            udir = Path(tmp) / "u"
            bpath = Path(tmp) / "backup.sqlite"

            buf_bk = io.StringIO()
            with redirect_stdout(buf_bk):
                rc_bk = cli_main([
                    "--opt-in", UNIFIED_STORE_OPT_IN,
                    "--synthetic-dev-key",
                    "--unified-dir", str(udir),
                    "backup",
                    "--dest", str(bpath),
                ])
            self.assertEqual(rc_bk, 0)

            buf_rs = io.StringIO()
            with redirect_stdout(buf_rs):
                rc_rs = cli_main([
                    "--opt-in", UNIFIED_STORE_OPT_IN,
                    "--synthetic-dev-key",
                    "--unified-dir", str(udir),
                    "verify-restore",
                    "--backup", str(bpath),
                ])
            self.assertEqual(rc_rs, 0)
            out = json.loads(buf_rs.getvalue())
            self.assertTrue(out["ok"])
            self.assertTrue(out["restore_drill"]["seal_verified"])
            self.assertEqual(len(out["correlation_id"]), 32)


class TestUnifiedStoreCliReleaseAF(unittest.TestCase):
    def test_backup_rotate_verifies_and_prunes_only_managed_snapshots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            udir = base / "u"
            bdir = base / "backups"
            bdir.mkdir(mode=0o700)
            unrelated = bdir / "keep-me.txt"
            unrelated.write_text("do not prune", encoding="utf-8")

            # Seed store with one synthetic row
            store = UnifiedRelayStore(udir, unified_store_cli._SYNTHETIC_DEV_KEY, opt_in=UNIFIED_STORE_OPT_IN)
            try:
                store.apply_batch([("s2_rooms", "ops-rot", {"room_id": "ops-rot"})])
            finally:
                store.close()

            # Pre-populate two older managed snapshots
            old1 = bdir / "relay-backup-20250101T000000Z.sqlite"
            old2 = bdir / "relay-backup-20250102T000000Z.sqlite"
            old1.write_bytes(b"old1")
            old2.write_bytes(b"old2")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = unified_store_cli.main([
                    "--opt-in", UNIFIED_STORE_OPT_IN,
                    "--synthetic-dev-key",
                    "--unified-dir", str(udir),
                    "backup-rotate",
                    "--backup-dir", str(bdir),
                    "--keep", "2",
                ])
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertTrue(out["ok"])
            self.assertEqual(out["rotation"]["quick_check"], "ok")
            self.assertEqual(out["rotation"]["pruned"], ["relay-backup-20250101T000000Z.sqlite"])
            self.assertEqual(len(out["rotation"]["retained"]), 2)
            self.assertFalse(old1.exists())
            self.assertTrue(old2.exists())
            self.assertTrue(unrelated.exists())

            # Table format smoke + keep<1 refusal
            buf_tbl = io.StringIO()
            with redirect_stdout(buf_tbl):
                rc_tbl = unified_store_cli.main([
                    "--format", "table",
                    "--opt-in", UNIFIED_STORE_OPT_IN,
                    "--synthetic-dev-key",
                    "--unified-dir", str(udir),
                    "backup-rotate",
                    "--backup-dir", str(bdir),
                    "--keep", "5",
                ])
            self.assertEqual(rc_tbl, 0)
            self.assertIn("Quick Check", buf_tbl.getvalue())

            with self.assertRaises(RelayError) as ctx:
                unified_store_cli.main([
                    "--opt-in", UNIFIED_STORE_OPT_IN,
                    "--synthetic-dev-key",
                    "--unified-dir", str(udir),
                    "backup-rotate",
                    "--backup-dir", str(bdir),
                    "--keep", "0",
                ])
            self.assertEqual(ctx.exception.code, "INVALID_KEEP_COUNT")

    def test_export_and_verify_audit_bundle_cli(self) -> None:
        import os
        import stat

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            udir = base / "u"
            bundle_path = base / "audit.json"
            store = UnifiedRelayStore(udir, unified_store_cli._SYNTHETIC_DEV_KEY, opt_in=UNIFIED_STORE_OPT_IN)
            try:
                store.apply_batch([("s2_rooms", "ops-audit", {"room_id": "ops-audit"})])
            finally:
                store.close()

            buf_exp = io.StringIO()
            with redirect_stdout(buf_exp):
                rc_exp = unified_store_cli.main([
                    "--opt-in", UNIFIED_STORE_OPT_IN,
                    "--synthetic-dev-key",
                    "--unified-dir", str(udir),
                    "export-audit",
                    "--dest", str(bundle_path),
                    "--bundle-id", "bundle-af-01",
                    "--repo-commit", "b95bfe235b8f57fdca8520e7c01b984e305233a2",
                ])
            self.assertEqual(rc_exp, 0)
            exp = json.loads(buf_exp.getvalue())
            self.assertTrue(exp["ok"])
            self.assertEqual(len(exp["audit"]["bundle_sha256"]), 64)
            if os.name == "posix":
                mode = stat.S_IMODE(bundle_path.stat().st_mode)
                self.assertEqual(mode, 0o600)

            buf_ver = io.StringIO()
            with redirect_stdout(buf_ver):
                rc_ver = unified_store_cli.main([
                    "--format", "table",
                    "--opt-in", UNIFIED_STORE_OPT_IN,
                    "--synthetic-dev-key",
                    "--unified-dir", str(udir),
                    "verify-audit",
                    "--bundle", str(bundle_path),
                ])
            self.assertEqual(rc_ver, 0)
            self.assertIn("Audit Verified", buf_ver.getvalue())
            self.assertIn("[OK]", buf_ver.getvalue())
            raw_bundle = json.loads(bundle_path.read_text(encoding="ascii"))
            self.assertNotIn("release_manifest", raw_bundle["payload"]["metadata"])

            # With --include-manifest embeds SHA-256 summary and stays verifiable
            mroot = base / "pkg"
            mroot.mkdir()
            (mroot / "alpha.py").write_text("x = 1\n", encoding="utf-8")
            bundle_m = base / "audit-manifest.json"
            buf_m = io.StringIO()
            with redirect_stdout(buf_m):
                rc_m = unified_store_cli.main([
                    "--opt-in", UNIFIED_STORE_OPT_IN,
                    "--synthetic-dev-key",
                    "--unified-dir", str(udir),
                    "export-audit",
                    "--dest", str(bundle_m),
                    "--bundle-id", "bundle-v3-manifest",
                    "--repo-commit", "7403e56fcef60512e2dd3460eda3d57ef952edf0",
                    "--include-manifest",
                    "--manifest-root", str(mroot),
                ])
            self.assertEqual(rc_m, 0)
            out_m = json.loads(buf_m.getvalue())
            self.assertEqual(len(out_m["audit"]["manifest_sha256"]), 64)
            self.assertEqual(out_m["audit"]["manifest_file_count"], 1)
            loaded_m = json.loads(bundle_m.read_text(encoding="ascii"))
            self.assertEqual(
                loaded_m["payload"]["metadata"]["release_manifest"]["manifest_sha256"],
                out_m["audit"]["manifest_sha256"],
            )
            buf_vm = io.StringIO()
            with redirect_stdout(buf_vm):
                rc_vm = unified_store_cli.main([
                    "--format", "table",
                    "--opt-in", UNIFIED_STORE_OPT_IN,
                    "--synthetic-dev-key",
                    "--unified-dir", str(udir),
                    "verify-audit",
                    "--bundle", str(bundle_m),
                ])
            self.assertEqual(rc_vm, 0)
            self.assertIn("[OK]", buf_vm.getvalue())


class TestUnifiedStoreCliPass5Hardening(unittest.TestCase):
    def test_quick_check_readonly_refuses_symlink(self) -> None:
        import os
        if os.name != "posix":
            self.skipTest("POSIX symlink test")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target.sqlite"
            target.write_bytes(b"")
            link = root / "link.sqlite"
            link.symlink_to(target)
            with self.assertRaises(RelayError) as ctx:
                unified_store_cli._quick_check_readonly(link)
            self.assertEqual(ctx.exception.code, "SYMLINK_BACKUP_REFUSED")
