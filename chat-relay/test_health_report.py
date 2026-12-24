"""Unit tests for read-only redacted health_report.py."""
from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from dead_letter import DeadLetterQueue
from health_report import _format_human, build_health_report, main
from webhook_dedupe import WebhookDedupeStore


class TestHealthReport(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ldw-health-")
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_build_health_report_ok_and_redacted(self) -> None:
        dedupe_path = self.root / "wh_dedupe.json"
        store = WebhookDedupeStore(dedupe_path, ttl_s=3600, max_entries=10)
        store.check_and_record("evt-secret-free-1")

        dlq = DeadLetterQueue()
        dlq.record_failure("m-1", "muse", "timeout")

        report = build_health_report(
            store_dir=self.root,
            webhook_dedupe_path=dedupe_path,
            dlq=dlq,
            env={},
        )
        self.assertEqual(report["schema_version"], "ldw-relay-health-v1")
        self.assertTrue(report["ok"])
        self.assertEqual(report["status"], "READY_READ_ONLY")
        self.assertEqual(report["wake_authority"], "NONE")
        self.assertFalse(report["standing_listener_started"])
        self.assertTrue(report["doctor"]["poll_only_ok"])
        self.assertTrue(report["doctor"]["wake_none_ok"])
        self.assertTrue(report["webhook_dedupe"]["ok"])
        self.assertEqual(report["webhook_dedupe"]["entry_count"], 1)
        self.assertEqual(report["dead_letter"]["counts"]["total"], 1)

        # Ensure raw event ID does not leak into summary.
        self.assertNotIn("evt-secret-free-1", json.dumps(report))

    def test_build_health_report_fails_closed_on_bad_env(self) -> None:
        report = build_health_report(
            env={"LDW_RELAY_STANDING_LISTENER_ENABLED": "true"},
        )
        self.assertFalse(report["ok"])
        self.assertEqual(report["status"], "DEGRADED")
        self.assertFalse(report["config"]["ok"])
        human = _format_human(report)
        self.assertIn("[ERR] DEGRADED", human)
        self.assertIn("Hint:", human)

    def test_build_health_report_relay_master_secret_vs_prefixed_legacy(self) -> None:
        ok_report = build_health_report(env={"RELAY_MASTER_SECRET": "synthetic-only"})
        self.assertTrue(ok_report["ok"])
        self.assertEqual(ok_report["status"], "READY_READ_ONLY")

        bad_report = build_health_report(env={"LDW_RELAY_MASTER_SECRET": "synthetic-only"})
        self.assertFalse(bad_report["ok"])
        self.assertEqual(bad_report["status"], "DEGRADED")
        self.assertFalse(bad_report["config"]["ok"])

    def test_cli_json_and_table_exit_zero(self) -> None:
        buf = StringIO()
        with redirect_stdout(buf):
            code = main(["--json"])
        self.assertEqual(code, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["schema_version"], "ldw-relay-health-v1")

        buf_fmt = StringIO()
        with redirect_stdout(buf_fmt):
            code_fmt = main(["--format", "json"])
        self.assertEqual(code_fmt, 0)
        self.assertEqual(json.loads(buf_fmt.getvalue())["status"], "READY_READ_ONLY")

        buf_tbl = StringIO()
        with redirect_stdout(buf_tbl):
            code_tbl = main(["--format", "table"])
        self.assertEqual(code_tbl, 0)
        self.assertIn("[OK] READY_READ_ONLY", buf_tbl.getvalue())
        self.assertIn("Wake Authority", buf_tbl.getvalue())

    def test_format_human_includes_store_dir_and_manifest_when_present(self) -> None:
        report = {
            "ok": True,
            "status": "READY_READ_ONLY",
            "correlation_id": "corr-1",
            "wake_authority": "NONE",
            "standing_listener_started": False,
            "doctor": {
                "loaded_modules": 27,
                "total_modules": 27,
                "registry_bindings": 8,
                "poll_only_ok": True,
                "wake_none_ok": True,
                "warnings": [],
                "store_dir": {
                    "ok": True,
                    "exists": True,
                    "sqlite_files": ["a.sqlite"],
                    "symlinks": [],
                },
                "manifest": {
                    "ok": True,
                    "error": None,
                    "missing": [],
                    "modified": [],
                    "unexpected": [],
                    "symlinks": [],
                },
            },
            "config": {"ok": True, "error": None},
            "webhook_dedupe": None,
            "dead_letter": None,
        }
        human = _format_human(report)
        self.assertIn("Store Dir", human)
        self.assertIn("sqlite=1", human)
        self.assertIn("Manifest", human)
        self.assertIn("missing=0", human)

        report["doctor"]["manifest"] = {"ok": False, "error": "BAD_JSON"}
        human_err = _format_human(report)
        self.assertIn("error=BAD_JSON", human_err)

    def test_symlinked_webhook_dedupe_path_fails_closed(self) -> None:
        import os

        if os.name != "posix":
            self.skipTest("posix symlink test")
        link_path = self.root / "wh_dedupe_link.json"
        link_path.symlink_to(self.root / "missing-target.json")
        report = build_health_report(webhook_dedupe_path=link_path, env={})
        self.assertFalse(report["ok"])
        self.assertFalse(report["webhook_dedupe"]["ok"])
        self.assertEqual(report["webhook_dedupe"]["error"], "SYMLINK_REFUSED")
        human = _format_human(report)
        self.assertIn("error=SYMLINK_REFUSED", human)


    def test_table_and_json_parity(self) -> None:
        buf_t = StringIO()
        buf_j = StringIO()
        with redirect_stdout(buf_t):
            rc_t = main(["--format", "table"])
        with redirect_stdout(buf_j):
            rc_j = main(["--format", "json"])
        self.assertEqual(rc_t, rc_j)
        self.assertEqual(rc_t, 0)
        raw_json = buf_j.getvalue()
        self.assertNotIn("NaN", raw_json)
        self.assertNotIn("Infinity", raw_json)
        data = json.loads(raw_json)
        table = buf_t.getvalue()
        self.assertIn(data["status"], table)
        self.assertIn(f"{data['doctor']['loaded_modules']}/{data['doctor']['total_modules']} loaded", table)
        self.assertIn(f"{data['doctor']['registry_bindings']} bindings", table)
        self.assertIn(data["wake_authority"], table)

    def test_check_backup_dir_healthy_and_symlink_refused(self) -> None:
        import os

        bdir = self.root / "backups"
        bdir.mkdir()
        (bdir / "unified-20261223.sqlite").write_bytes(b"sqlite-placeholder")

        buf_j = StringIO()
        buf_t = StringIO()
        with redirect_stdout(buf_j):
            rc_j = main(["--check-backup-dir", str(bdir), "--format", "json"])
        with redirect_stdout(buf_t):
            rc_t = main(["--check-backup-dir", str(bdir), "--format", "table"])
        self.assertEqual(rc_j, 0)
        self.assertEqual(rc_t, 0)
        data = json.loads(buf_j.getvalue())
        self.assertTrue(data["doctor"]["backup_dir"]["ok"])
        self.assertEqual(data["doctor"]["backup_dir"]["backup_count"], 1)
        table = buf_t.getvalue()
        self.assertIn("Backup Dir", table)
        self.assertIn("count=1", table)

        if os.name == "posix":
            blink = self.root / "backups-link"
            blink.symlink_to(bdir)
            bad = build_health_report(backup_dir=blink, env={})
            self.assertFalse(bad["ok"])
            self.assertFalse(bad["doctor"]["backup_dir"]["ok"])
            self.assertIn("symlinks=1", _format_human(bad))

    def test_check_backup_dir_missing_empty_and_internal_symlink_edges(self) -> None:
        import os

        missing = self.root / "does-not-exist"
        rep_missing = build_health_report(backup_dir=missing, env={})
        self.assertFalse(rep_missing["ok"])
        self.assertFalse(rep_missing["doctor"]["backup_dir"]["ok"])
        self.assertEqual(rep_missing["doctor"]["backup_dir"]["error"], "MISSING")
        tbl_missing = _format_human(rep_missing)
        self.assertIn("latest_age=n/a", tbl_missing)
        self.assertIn("error=MISSING", tbl_missing)

        empty_dir = self.root / "empty-backups"
        empty_dir.mkdir()
        rep_empty = build_health_report(backup_dir=empty_dir, env={})
        self.assertTrue(rep_empty["ok"])
        self.assertFalse(rep_empty["strict_ok"])
        self.assertEqual(rep_empty["doctor"]["backup_dir"]["backup_count"], 0)
        self.assertIn("latest_age=n/a", _format_human(rep_empty))

        buf_s = StringIO()
        with redirect_stdout(buf_s):
            rc_strict = main(["--check-backup-dir", str(empty_dir), "--strict", "--format", "json"])
        self.assertEqual(rc_strict, 1)
        self.assertFalse(json.loads(buf_s.getvalue())["strict_ok"])

        if os.name == "posix":
            sym_inside = self.root / "sym-inside-backups"
            sym_inside.mkdir()
            (sym_inside / "link.sqlite").symlink_to(self.root / "missing-target.sqlite")
            rep_sym = build_health_report(backup_dir=sym_inside, env={})
            self.assertFalse(rep_sym["ok"])
            self.assertEqual(rep_sym["doctor"]["backup_dir"]["error"], "SYMLINK_IN_BACKUP_DIR")
            self.assertIn("error=SYMLINK_IN_BACKUP_DIR", _format_human(rep_sym))


if __name__ == "__main__":
    unittest.main()
