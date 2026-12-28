"""End-to-end report, webhook, digest, and CLI artifact tests."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from website_care_health.canonical import digest_json
from website_care_health.cli import main
from website_care_health.pipeline import run_pipeline

from helpers import FIXTURES, load_fixture


class PipelineTests(unittest.TestCase):
    def test_report_digest_matches_body(self) -> None:
        result = run_pipeline(load_fixture("healthy.json"))
        report = dict(result["report"])
        digest = report.pop("digest")
        self.assertEqual(digest, digest_json(report))
        self.assertEqual(result["report"]["generated_at"], "2026-12-25T12:00:00Z")

    def test_repeated_healthy_runs_are_identical(self) -> None:
        first = run_pipeline(load_fixture("healthy.json"))
        second = run_pipeline(load_fixture("healthy.json"))
        self.assertEqual(first["report"]["digest"], second["report"]["digest"])
        self.assertEqual(first["markdown"], second["markdown"])
        self.assertEqual(first["webhook"]["digest"], second["webhook"]["digest"])

    def test_markdown_contains_client_delivery_sections(self) -> None:
        markdown = run_pipeline(load_fixture("healthy.json"))["markdown"]
        self.assertIn("Weekly Website Care & SEO Health Summary", markdown)
        self.assertIn("HTTP availability", markdown)
        self.assertIn("TLS certificates", markdown)
        self.assertIn("DomScan", markdown)
        self.assertIn("ZeroRank", markdown)
        self.assertIn("Acme Bakery", markdown)

    def test_monthly_markdown_title(self) -> None:
        markdown = run_pipeline(load_fixture("domscan_drop.json"))["markdown"]
        self.assertIn("Monthly Website Care & SEO Health Summary", markdown)

    def test_webhook_payload_is_normalized(self) -> None:
        result = run_pipeline(load_fixture("ssl_critical.json"))
        event = result["webhook"]
        self.assertEqual(event["schema"], "ldw.website-care-health.event.v1")
        self.assertEqual(event["event_type"], "website_care.health.evaluated")
        self.assertEqual(event["source"], "cli")
        self.assertEqual(event["overall_severity"], "CRITICAL")
        self.assertEqual(event["report_digest"], result["report"]["digest"])
        self.assertEqual(len(event["new_alerts"]), 1)
        self.assertEqual(event["llm_calls"], 0)
        self.assertEqual(len(event["idempotency_key"]), 64)

    def test_cli_writes_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            code = main(
                [
                    "--input",
                    str(FIXTURES / "healthy.json"),
                    "--out-dir",
                    str(out_dir),
                ]
            )
            self.assertEqual(code, 0)
            report = json.loads((out_dir / "health-report.json").read_text(encoding="utf-8"))
            event = json.loads((out_dir / "health-event.json").read_text(encoding="utf-8"))
            markdown = (out_dir / "health-summary.md").read_text(encoding="utf-8")
            self.assertEqual(report["overall_severity"], "OK")
            self.assertEqual(event["report_digest"], report["digest"])
            self.assertIn("Website Care & SEO Health Summary", markdown)


if __name__ == "__main__":
    unittest.main()
