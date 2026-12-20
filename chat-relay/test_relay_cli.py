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


if __name__ == "__main__":
    unittest.main()
