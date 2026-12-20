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


if __name__ == "__main__":
    unittest.main()
