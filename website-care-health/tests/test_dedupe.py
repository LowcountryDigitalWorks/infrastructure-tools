"""Idempotent alert deduplication tests."""

from __future__ import annotations

import unittest

from website_care_health.pipeline import run_pipeline

from helpers import load_fixture


class DedupeTests(unittest.TestCase):
    def test_second_run_suppresses_identical_alerts(self) -> None:
        first = run_pipeline(load_fixture("ssl_warn.json"))
        self.assertEqual(first["evaluation"]["new_alert_count"], 1)
        self.assertTrue(first["webhook"]["new_alerts"])
        keys = first["next_alert_keys"]

        replay = load_fixture("ssl_warn.json")
        replay["previous_alert_keys"] = keys
        second = run_pipeline(replay)
        self.assertEqual(second["evaluation"]["new_alert_count"], 0)
        self.assertEqual(second["evaluation"]["suppressed_alert_count"], 1)
        self.assertEqual(second["webhook"]["new_alerts"], [])
        self.assertTrue(second["report"]["alerts"][0]["duplicate"])
        self.assertFalse(second["report"]["alerts"][0]["emit"])
        self.assertEqual(
            first["report"]["alerts"][0]["dedupe_key"],
            second["report"]["alerts"][0]["dedupe_key"],
        )

    def test_severity_change_emits_new_alert(self) -> None:
        warn = run_pipeline(load_fixture("ssl_warn.json"))
        critical_input = load_fixture("ssl_critical.json")
        critical_input["previous_alert_keys"] = warn["next_alert_keys"]
        critical = run_pipeline(critical_input)
        self.assertEqual(critical["evaluation"]["new_alert_count"], 1)
        self.assertEqual(critical["webhook"]["new_alerts"][0]["code"], "TLS_EXPIRY_CRITICAL")
        self.assertNotEqual(
            warn["report"]["alerts"][0]["dedupe_key"],
            critical["report"]["alerts"][0]["dedupe_key"],
        )

    def test_http_replay_does_not_spam(self) -> None:
        first = run_pipeline(load_fixture("http_down.json"))
        replay = load_fixture("http_down.json")
        replay["previous_alert_keys"] = first["next_alert_keys"]
        second = run_pipeline(replay)
        self.assertGreater(first["evaluation"]["new_alert_count"], 0)
        self.assertEqual(second["evaluation"]["new_alert_count"], 0)
        self.assertEqual(
            first["evaluation"]["new_alert_count"],
            second["evaluation"]["suppressed_alert_count"],
        )


if __name__ == "__main__":
    unittest.main()
