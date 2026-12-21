"""Unit tests for bench_hot_paths.py with generous CI-safe latency bounds."""
from __future__ import annotations

import json
import unittest
from contextlib import redirect_stdout
from io import StringIO

from bench_hot_paths import main, run_benchmarks


class TestBenchHotPaths(unittest.TestCase):
    def test_run_benchmarks_structure_and_headroom(self) -> None:
        report = run_benchmarks(iterations=8)
        self.assertEqual(report["schema_version"], "ldw-relay-bench-v1")
        self.assertTrue(report["isolated_temp_dir"])
        self.assertFalse(report["standing_listener_started"])
        expected = {
            "event_signal_write",
            "webhook_dedupe_record",
            "webhook_pipeline_e2e",
            "unified_store_write",
        }
        self.assertEqual(set(report["benchmarks"].keys()), expected)
        for name, stats in report["benchmarks"].items():
            self.assertEqual(stats["count"], 8, name)
            self.assertGreaterEqual(stats["p50_ms"], 0.0, name)
            self.assertGreaterEqual(stats["p95_ms"], stats["p50_ms"], name)
            self.assertGreaterEqual(stats["max_ms"], stats["p95_ms"], name)
            # Generous upper bound so low-power / busy CI never flakes
            self.assertLess(stats["p95_ms"], 5000.0, name)

    def test_cli_json_output(self) -> None:
        buf = StringIO()
        with redirect_stdout(buf):
            code = main(["--iterations", "5", "--json"])
        self.assertEqual(code, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["iterations"], 5)

    def test_invalid_iterations_rejected(self) -> None:
        with self.assertRaises(ValueError):
            run_benchmarks(iterations=1)


if __name__ == "__main__":
    unittest.main()
