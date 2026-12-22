"""Unit tests for unified relay_cli."""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from audit_export import verify_audit_bundle
from relay_cli import main as cli_main


def _run_cli(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli_main(argv)
    return rc, buf.getvalue().strip()


class RelayCliTests(unittest.TestCase):
    def test_poll_and_export_audit_and_dead_letter_and_handoff(self) -> None:
        rc, out = _run_cli(["poll"])
        self.assertEqual(rc, 0)
        poll_data = json.loads(out)
        self.assertEqual(poll_data["default_mode"], "poll_only")
        self.assertEqual(poll_data["excluded"], [])
        for lifted in ("muse", "vesper", "codex"):
            self.assertEqual(poll_data["bindings"][lifted]["adapter_mode"], "poll_only")
            self.assertEqual(poll_data["bindings"][lifted]["wake_authority"], "NONE")

        rc, out = _run_cli(
            [
                "--synthetic-dev-key",
                "export-audit",
                "--bundle-id",
                "cli-audit-1",
                "--repo-commit",
                "35bff20ff988594933c535e31f9111d2244dd66b",
            ]
        )
        self.assertEqual(rc, 0)
        bundle = json.loads(out)
        verify_audit_bundle(bundle)

        rc, out = _run_cli(
            [
                "--synthetic-dev-key",
                "dead-letter",
                "--message-id",
                "dlq-cli-1",
                "--max-retries",
                "1",
                "--approve-by",
                "eddie",
            ]
        )
        self.assertEqual(rc, 0)
        dlq_data = json.loads(out)
        self.assertEqual(dlq_data["item"]["state"], "REPLAY_APPROVED")

        rc, out = _run_cli(
            ["--synthetic-dev-key", "handoff", "--task-id", "task-cli-1"]
        )
        self.assertEqual(rc, 0)
        task_data = json.loads(out)
        self.assertTrue(task_data["ok"])

    def test_init_room_and_witness_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jdir = Path(tmp) / "journal"
            wfile = Path(tmp) / "witness.json"

            rc, _ = _run_cli(
                ["--synthetic-dev-key", "init", "--journal-dir", str(jdir)]
            )
            self.assertEqual(rc, 0)

            rc, _ = _run_cli(
                [
                    "--synthetic-dev-key",
                    "room",
                    "create",
                    "--journal-dir",
                    str(jdir),
                    "--room-id",
                    "cli-room",
                ]
            )
            self.assertEqual(rc, 0)

            rc, _ = _run_cli(
                [
                    "--synthetic-dev-key",
                    "room",
                    "post",
                    "--journal-dir",
                    str(jdir),
                    "--room-id",
                    "cli-room",
                    "--message-id",
                    "11111111-1111-4111-8111-111111111111",
                    "--body",
                    "hello cli",
                ]
            )
            self.assertEqual(rc, 0)

            rc, out = _run_cli(
                [
                    "--synthetic-dev-key",
                    "room",
                    "read",
                    "--journal-dir",
                    str(jdir),
                    "--actor",
                    "gemini",
                    "--room-id",
                    "cli-room",
                ]
            )
            self.assertEqual(rc, 0)
            read_data = json.loads(out)
            self.assertEqual(len(read_data["page"]["messages"]), 1)

            rc, out = _run_cli(
                [
                    "verify-witness",
                    "--witness-file",
                    str(wfile),
                    "--init-mac",
                    "abc123",
                    "--wall-high-ms",
                    "5000",
                ]
            )
            self.assertEqual(rc, 0)
            w_data = json.loads(out)
            self.assertEqual(w_data["head"]["seq"], 1)


    def test_signal_emit_check_and_send_dm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jdir = Path(tmp) / "dm_journal"
            sig_file = Path(tmp) / "signal.json"

            rc, out = _run_cli(
                [
                    "--synthetic-dev-key",
                    "send-dm",
                    "--journal-dir",
                    str(jdir),
                    "--message-id",
                    "33333333-3333-4333-8333-333333333333",
                    "--body",
                    "synthetic dm",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["status"], "IN_MAILBOX")

            rc, out = _run_cli(
                [
                    "signal-emit",
                    "--signal-file",
                    str(sig_file),
                    "--principal",
                    "codex",
                    "--room-id",
                    "ops-relay",
                    "--seq",
                    "4",
                ]
            )
            self.assertEqual(rc, 0)
            emitted = json.loads(out)
            self.assertEqual(emitted["wake_authority"], "NONE")
            self.assertTrue(sig_file.exists())

            rc, out = _run_cli(
                [
                    "signal-check",
                    "--signal-file",
                    str(sig_file),
                    "--room-id",
                    "ops-relay",
                    "--last-seen-seq",
                    "3",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["should_poll"])

            rc, out = _run_cli(
                [
                    "signal-check",
                    "--signal-file",
                    str(sig_file),
                    "--room-id",
                    "ops-relay",
                    "--last-seen-seq",
                    "4",
                    "--last-seen-etag",
                    emitted["etag"],
                ]
            )
            self.assertEqual(rc, 0)
            self.assertFalse(json.loads(out)["should_poll"])


class RelayCliHardeningPass5Tests(unittest.TestCase):
    def test_symlink_and_non_finite_json_refused(self) -> None:
        import os
        if os.name != "posix":
            self.skipTest("POSIX symlink test")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_dir = root / "real_dir"
            real_dir.mkdir(mode=0o755)
            link_dir = root / "link_dir"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(SystemExit):
                cli_main(["--synthetic-dev-key", "init", "--journal-dir", str(link_dir)])

            real_sig = root / "real_signal.json"
            real_sig.write_text('{"etag":"abc","rooms":{}}', encoding="utf-8")
            link_sig = root / "link_signal.json"
            link_sig.symlink_to(real_sig)
            with self.assertRaises(SystemExit):
                cli_main(["signal-check", "--signal-file", str(link_sig), "--room-id", "ops"])

            nan_sig = root / "nan_signal.json"
            nan_sig.write_text('{"etag":"abc","seq":NaN}', encoding="utf-8")
            with self.assertRaises(SystemExit):
                cli_main(["signal-check", "--signal-file", str(nan_sig), "--room-id", "ops"])

            real_wit = root / "real_witness.json"
            real_wit.write_text("{}", encoding="utf-8")
            link_wit = root / "link_witness.json"
            link_wit.symlink_to(real_wit)
            with self.assertRaises(SystemExit):
                cli_main(["verify-witness", "--witness-file", str(link_wit)])

if __name__ == "__main__":
    unittest.main()
