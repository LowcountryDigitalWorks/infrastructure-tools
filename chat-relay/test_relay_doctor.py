"""Unit tests for read-only diagnostics CLI (`relay_doctor.py`)."""
from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import relay_doctor


class RelayDoctorTests(unittest.TestCase):
    def test_doctor_reports_healthy_runtime_and_registry(self) -> None:
        report = relay_doctor.run_doctor()
        self.assertTrue(report["ok"])
        self.assertFalse(report["standing_listener_started"])
        self.assertEqual(report["mode"], "read_only_doctor")
        self.assertTrue(report["runtime"]["ok"])
        self.assertTrue(report["imports"]["ok"])
        self.assertEqual(report["imports"]["loaded_count"], len(relay_doctor.CORE_MODULES))
        self.assertTrue(report["registry"]["ok"])
        self.assertIn("muse", report["registry"]["excluded_principals"])
        self.assertIn("vesper", report["registry"]["excluded_principals"])

    def test_store_dir_inspection_warns_on_sidecar_and_open_perms(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "store"
            sdir.mkdir(mode=0o755)
            if os.name == "posix":
                os.chmod(sdir, 0o755)
            (sdir / "journal.sqlite").write_bytes(b"")
            (sdir / "journal.sqlite-wal").write_bytes(b"")
            report = relay_doctor.run_doctor(store_dir=sdir)
            self.assertTrue(report["ok"])
            self.assertFalse(report["strict_ok"])
            self.assertIn("journal.sqlite", report["store_dir"]["sqlite_files"])
            self.assertIn("journal.sqlite-wal", report["store_dir"]["sqlite_files"])
            self.assertTrue(any("sidecar" in w for w in report["warnings"]))

    def test_store_dir_flags_missing_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist"
            r_missing = relay_doctor.run_doctor(store_dir=missing)
            self.assertFalse(r_missing["ok"])

            if os.name == "posix":
                sdir = Path(tmp) / "symstore"
                sdir.mkdir(mode=0o700)
                target = Path(tmp) / "outside.sqlite"
                target.write_bytes(b"")
                (sdir / "link.sqlite").symlink_to(target)
                r_sym = relay_doctor.run_doctor(store_dir=sdir)
                self.assertFalse(r_sym["ok"])
                self.assertEqual(r_sym["store_dir"]["symlinks"], ["link.sqlite"])

    def test_cli_json_and_strict_exit_codes(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = relay_doctor.main(["--json", "--strict"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertTrue(parsed["strict_ok"])

        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "dirty"
            sdir.mkdir(mode=0o700)
            (sdir / "a.sqlite-journal").write_bytes(b"")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_strict = relay_doctor.main(["--store-dir", str(sdir), "--strict"])
            self.assertEqual(rc_strict, 1)
            self.assertIn("WARN:", buf2.getvalue())

    def test_import_failure_surfaces_honestly(self) -> None:
        with patch("relay_doctor.importlib.import_module", side_effect=ImportError("boom")):
            res = relay_doctor.check_imports(("fake_mod",))
        self.assertFalse(res["ok"])
        self.assertIn("fake_mod", res["failures"])


if __name__ == "__main__":
    unittest.main()
