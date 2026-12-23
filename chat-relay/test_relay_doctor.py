"""Unit tests for read-only diagnostics CLI (`relay_doctor.py`)."""
from __future__ import annotations

import io
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import relay_doctor
from release_manifest import generate_manifest, write_manifest_file


class RelayDoctorTests(unittest.TestCase):
    def test_doctor_reports_healthy_runtime_config_and_registry(self) -> None:
        report = relay_doctor.run_doctor()
        self.assertTrue(report["ok"])
        self.assertFalse(report["standing_listener_started"])
        self.assertEqual(report["mode"], "read_only_doctor")
        self.assertTrue(report["correlation_id"])
        self.assertTrue(report["runtime"]["ok"])
        self.assertTrue(report["imports"]["ok"])
        self.assertEqual(report["imports"]["loaded_count"], len(relay_doctor.CORE_MODULES))
        self.assertTrue(report["config"]["ok"])
        self.assertTrue(report["registry"]["ok"])
        self.assertEqual(report["registry"]["excluded_principals"], [])
        self.assertEqual(report["registry"]["participant_count"], 8)

    def test_store_dir_inspection_warns_on_sidecar_open_perms_and_signal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "store"
            sdir.mkdir(mode=0o755)
            if os.name == "posix":
                os.chmod(sdir, 0o755)
            db_path = sdir / "journal.sqlite"
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY)")
                conn.commit()
            finally:
                conn.close()
            (sdir / "journal.sqlite-wal").write_bytes(b"")
            (sdir / "signal.json.lock").write_bytes(b"")
            sig_path = sdir / "signal.json"
            sig_path.write_text("{}", encoding="utf-8")
            if os.name == "posix":
                os.chmod(sig_path, 0o666)
            report = relay_doctor.run_doctor(store_dir=sdir)
            self.assertTrue(report["ok"])
            self.assertFalse(report["strict_ok"])
            self.assertIn("journal.sqlite", report["store_dir"]["sqlite_files"])
            self.assertIn("journal.sqlite-wal", report["store_dir"]["sqlite_files"])
            self.assertEqual(report["store_dir"]["sqlite_quick_check"]["journal.sqlite"], "ok")
            self.assertEqual(report["store_dir"]["lock_files"], ["signal.json.lock"])
            self.assertTrue(any("sidecar" in w for w in report["warnings"]))
            if os.name == "posix":
                self.assertTrue(any("world-writable" in w for w in report["warnings"]))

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

                broken = Path(tmp) / "broken-store"
                broken.symlink_to(Path(tmp) / "nonexistent-target")
                r_broken = relay_doctor.run_doctor(store_dir=broken)
                self.assertFalse(r_broken["ok"])
                self.assertEqual(r_broken["store_dir"]["symlinks"], ["broken-store"])
                self.assertTrue(any("broken symlink" in w for w in r_broken["warnings"]))

                reg_file = Path(tmp) / "not-a-dir"
                reg_file.write_text("x", encoding="utf-8")
                r_file = relay_doctor.run_doctor(store_dir=reg_file)
                self.assertFalse(r_file["ok"])
                self.assertTrue(any("not a directory" in w for w in r_file["warnings"]))

                dir_sqlite = sdir / "nested.sqlite"
                dir_sqlite.mkdir()
                r_dir_sq = relay_doctor.run_doctor(store_dir=sdir)
                self.assertNotIn("nested.sqlite", r_dir_sq["store_dir"]["sqlite_quick_check"])

    def test_cli_json_and_strict_exit_codes(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = relay_doctor.main(["--json", "--strict"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertTrue(parsed["strict_ok"])
        self.assertIn("correlation_id", parsed)
        self.assertIn("config", parsed)

        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "dirty"
            sdir.mkdir(mode=0o700)
            (sdir / "a.sqlite-journal").write_bytes(b"")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_strict = relay_doctor.main(["--store-dir", str(sdir), "--strict"])
            self.assertEqual(rc_strict, 1)
            self.assertIn("[WARN]", buf2.getvalue())
            self.assertIn("Hint:", buf2.getvalue())

    def test_import_failure_surfaces_honestly(self) -> None:
        with patch("relay_doctor.importlib.import_module", side_effect=ImportError("boom")):
            res = relay_doctor.check_imports(("fake_mod",))
        self.assertFalse(res["ok"])
        self.assertIn("fake_mod", res["failures"])


    def test_manifest_check_passes_and_catches_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mroot = Path(tmp) / "bundle"
            mroot.mkdir(mode=0o700)
            sample = mroot / "a.py"
            sample.write_text("x = 1\n", encoding="utf-8")
            mpath = Path(tmp) / "manifest.json"
            write_manifest_file(mpath, generate_manifest(mroot))

            ok_report = relay_doctor.run_doctor(manifest_path=mpath, manifest_root=mroot)
            self.assertTrue(ok_report["ok"])
            self.assertTrue(ok_report["manifest"]["ok"])

            sample.write_text("x = 2\n", encoding="utf-8")
            bad_report = relay_doctor.run_doctor(manifest_path=mpath, manifest_root=mroot)
            self.assertFalse(bad_report["ok"])
            self.assertFalse(bad_report["manifest"]["ok"])
            self.assertIn("a.py", bad_report["manifest"]["modified"])


    def test_cli_format_table_and_json_epilog(self) -> None:
        buf_t = io.StringIO()
        with redirect_stdout(buf_t):
            rc = relay_doctor.main(["--format", "table", "--strict"])
        self.assertEqual(rc, 0)
        self.assertIn("[OK]", buf_t.getvalue())
        self.assertIn("Imports", buf_t.getvalue())
        self.assertIn("Exit codes:", relay_doctor.build_parser().epilog or "")

        buf_j = io.StringIO()
        with redirect_stdout(buf_j):
            rc_j = relay_doctor.main(["--format", "json", "--strict"])
        self.assertEqual(rc_j, 0)
        self.assertTrue(json.loads(buf_j.getvalue())["strict_ok"])


    def test_check_backup_dir_healthy_empty_missing_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / "backups"
            bdir.mkdir(mode=0o700)
            old_f = bdir / "backup-1.tar.gz"
            new_f = bdir / "backup-2.tar.gz"
            old_f.write_bytes(b"a" * 10)
            new_f.write_bytes(b"b" * 25)
            os.utime(old_f, (1000.0, 1000.0))
            os.utime(new_f, (2000.0, 2000.0))

            res = relay_doctor.inspect_backup_dir(bdir, now=2060.0)
            self.assertTrue(res["ok"])
            self.assertEqual(res["backup_count"], 2)
            self.assertEqual(res["latest_file"], "backup-2.tar.gz")
            self.assertEqual(res["latest_age_s"], 60.0)
            self.assertEqual(res["latest_size_bytes"], 25)
            self.assertEqual(res["total_size_bytes"], 35)

            # CLI table & JSON output
            buf_t = io.StringIO()
            with redirect_stdout(buf_t):
                rc_t = relay_doctor.main(["--check-backup-dir", str(bdir), "--format", "table"])
            self.assertEqual(rc_t, 0)
            self.assertIn("Backup Dir", buf_t.getvalue())
            self.assertIn("count=2", buf_t.getvalue())

            buf_j = io.StringIO()
            with redirect_stdout(buf_j):
                rc_j = relay_doctor.main(["--check-backup-dir", str(bdir), "--format", "json"])
            self.assertEqual(rc_j, 0)
            parsed = json.loads(buf_j.getvalue())
            self.assertEqual(parsed["backup_dir"]["backup_count"], 2)

            # Empty directory warns (ok=True, strict_ok=False)
            edir = Path(tmp) / "empty-backups"
            edir.mkdir(mode=0o700)
            r_empty = relay_doctor.run_doctor(backup_dir=edir)
            self.assertTrue(r_empty["ok"])
            self.assertFalse(r_empty["strict_ok"])
            self.assertEqual(r_empty["backup_dir"]["backup_count"], 0)

            # Missing directory fails
            r_missing = relay_doctor.run_doctor(backup_dir=Path(tmp) / "no-such-dir")
            self.assertFalse(r_missing["ok"])
            self.assertEqual(r_missing["backup_dir"]["error"], "MISSING")

            # Regular file fails
            not_dir = Path(tmp) / "file.bak"
            not_dir.write_bytes(b"x")
            r_file = relay_doctor.run_doctor(backup_dir=not_dir)
            self.assertFalse(r_file["ok"])
            self.assertEqual(r_file["backup_dir"]["error"], "NOT_A_DIRECTORY")

            # Symlink dir refused
            if os.name == "posix":
                sym_dir = Path(tmp) / "sym-backups"
                sym_dir.symlink_to(bdir)
                r_sym = relay_doctor.run_doctor(backup_dir=sym_dir)
                self.assertFalse(r_sym["ok"])
                self.assertEqual(r_sym["backup_dir"]["error"], "SYMLINK_REFUSED")

if __name__ == "__main__":
    unittest.main()
