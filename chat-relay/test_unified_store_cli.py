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
