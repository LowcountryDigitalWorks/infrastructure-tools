"""Unit tests for synthetic pilot verification CLI (`pilot_check.py`)."""
from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout

import pilot_check
from relay import RelayError


class PilotCheckTests(unittest.TestCase):
    def test_default_pilot_checks_gm_dot_and_gemini(self) -> None:
        report = pilot_check.run_pilot_check("pilot")
        self.assertTrue(report["ok"])
        self.assertEqual(report["surfaces_checked"], ["gm-dot", "gemini"])
        self.assertTrue(report["stage4_smoke"]["ok"])
        self.assertTrue(report["stage5_smoke"]["ok"])
        for pid in ("gm-dot", "gemini"):
            self.assertTrue(report["surface_results"][pid]["all_passed"])

    def test_all_surfaces_and_json_cli(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = pilot_check.main(["--surface", "all", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["ok"])
        self.assertEqual(len(data["surfaces_checked"]), 8)

    def test_unknown_surface_raises(self) -> None:
        with self.assertRaises(RelayError) as ctx:
            pilot_check.run_pilot_check("unregistered-bot")
        self.assertEqual(ctx.exception.code, "UNKNOWN_SURFACE")

    def test_unknown_surface_cli_exits_2_cleanly(self) -> None:
        buf_j = io.StringIO()
        with redirect_stdout(buf_j):
            rc_j = pilot_check.main(["--surface", "unregistered-bot", "--format", "json"])
        self.assertEqual(rc_j, 2)
        payload = json.loads(buf_j.getvalue())
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"], "UNKNOWN_SURFACE")

        rc_t = pilot_check.main(["--surface", "unregistered-bot", "--format", "table"])
        self.assertEqual(rc_t, 2)


    def test_format_table_and_json_alias(self) -> None:
        buf_t = io.StringIO()
        with redirect_stdout(buf_t):
            rc_t = pilot_check.main(["--format", "table"])
        self.assertEqual(rc_t, 0)
        self.assertIn("[OK]", buf_t.getvalue())
        self.assertIn("Stage 4 Smoke", buf_t.getvalue())
        self.assertIn("Exit codes:", pilot_check.build_parser().epilog or "")

        buf_j = io.StringIO()
        with redirect_stdout(buf_j):
            rc_j = pilot_check.main(["--format", "json"])
        self.assertEqual(rc_j, 0)
        self.assertTrue(json.loads(buf_j.getvalue())["ok"])


    def test_table_and_json_parity_all_surfaces(self) -> None:
        buf_t = io.StringIO()
        buf_j = io.StringIO()
        with redirect_stdout(buf_t):
            rc_t = pilot_check.main(["--surface", "all", "--format", "table"])
        with redirect_stdout(buf_j):
            rc_j = pilot_check.main(["--surface", "all", "--format", "json"])
        self.assertEqual(rc_t, rc_j)
        self.assertEqual(rc_t, 0)
        raw_json = buf_j.getvalue()
        self.assertNotIn("NaN", raw_json)
        self.assertNotIn("Infinity", raw_json)
        data = json.loads(raw_json)
        table = buf_t.getvalue()
        for pid in data["surfaces_checked"]:
            self.assertIn(f"Surface {pid}", table)
        self.assertIn("PASS", table)


if __name__ == "__main__":
    unittest.main()
