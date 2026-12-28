"""Policy, severity, and anomaly classification tests."""

from __future__ import annotations

import unittest

from website_care_health.pipeline import run_pipeline
from website_care_health.policy import alert_dedupe_key, merge_policy

from helpers import load_fixture


def _codes(result: dict) -> set[str]:
    return {finding["code"] for finding in result["evaluation"]["findings"]}


class PolicyTests(unittest.TestCase):
    def test_healthy_baseline_is_ok(self) -> None:
        result = run_pipeline(load_fixture("healthy.json"))
        self.assertEqual(result["report"]["overall_severity"], "OK")
        self.assertEqual(result["evaluation"]["findings"], [])
        self.assertEqual(result["report"]["llm_calls"], 0)
        self.assertEqual(result["webhook"]["new_alerts"], [])

    def test_ssl_warning_at_or_under_21_days(self) -> None:
        result = run_pipeline(load_fixture("ssl_warn.json"))
        self.assertEqual(result["report"]["overall_severity"], "WARN")
        self.assertIn("TLS_EXPIRY_WARN", _codes(result))
        days = result["snapshot"]["tls_checks"][0]["days_remaining"]
        self.assertLessEqual(days, 21)
        self.assertGreater(days, 7)

    def test_ssl_critical_at_or_under_7_days(self) -> None:
        result = run_pipeline(load_fixture("ssl_critical.json"))
        self.assertEqual(result["report"]["overall_severity"], "CRITICAL")
        self.assertIn("TLS_EXPIRY_CRITICAL", _codes(result))
        self.assertLessEqual(result["snapshot"]["tls_checks"][0]["days_remaining"], 7)

    def test_http_non_2xx_and_latency_regression(self) -> None:
        result = run_pipeline(load_fixture("http_down.json"))
        codes = _codes(result)
        self.assertEqual(result["report"]["overall_severity"], "CRITICAL")
        self.assertIn("HTTP_NON_2XX", codes)
        self.assertIn("HTTP_LATENCY_ABSOLUTE", codes)
        self.assertIn("HTTP_LATENCY_REGRESSION", codes)

    def test_dns_a_record_drift(self) -> None:
        result = run_pipeline(load_fixture("dns_drift.json"))
        self.assertEqual(result["report"]["overall_severity"], "WARN")
        self.assertIn("DNS_DRIFT", _codes(result))
        changed = result["evaluation"]["findings"][0]["details"]["changed"]
        self.assertIn("A", changed)

    def test_domscan_score_drop_is_critical(self) -> None:
        result = run_pipeline(load_fixture("domscan_drop.json"))
        self.assertEqual(result["report"]["overall_severity"], "CRITICAL")
        self.assertIn("DOMSCAN_SCORE_DROP", _codes(result))

    def test_zerorank_top_keyword_drop_out_of_top_10(self) -> None:
        result = run_pipeline(load_fixture("zerorank_drop.json"))
        self.assertEqual(result["report"]["overall_severity"], "CRITICAL")
        self.assertIn("ZERORANK_DROPPED_OUT", _codes(result))

    def test_missing_spf_and_dmarc_warn(self) -> None:
        raw = load_fixture("healthy.json")
        raw["dns_snapshots"][0]["current"]["TXT"] = ["google-site-verification=fixture"]
        raw["dns_snapshots"][0]["current"]["SPF"] = None
        raw["dns_snapshots"][0]["current"]["DMARC"] = None
        raw["dns_snapshots"][0]["previous"] = raw["dns_snapshots"][0]["current"]
        result = run_pipeline(raw)
        codes = _codes(result)
        self.assertIn("DNS_MISSING_SPF", codes)
        self.assertIn("DNS_MISSING_DMARC", codes)
        self.assertEqual(result["report"]["overall_severity"], "WARN")

    def test_custom_ssl_thresholds(self) -> None:
        raw = load_fixture("ssl_warn.json")
        raw["policy"] = {"ssl_warn_days": 10, "ssl_critical_days": 3}
        result = run_pipeline(raw)
        self.assertEqual(result["report"]["overall_severity"], "OK")

    def test_alert_key_is_stable_and_independent_of_time(self) -> None:
        first = alert_dedupe_key(
            client_id="acme-bakery",
            site_id="www.acmebakery.example",
            code="TLS_EXPIRY_WARN",
            subject="www.acmebakery.example",
            severity="WARN",
        )
        second = alert_dedupe_key(
            client_id="acme-bakery",
            site_id="www.acmebakery.example",
            code="TLS_EXPIRY_WARN",
            subject="www.acmebakery.example",
            severity="WARN",
        )
        self.assertEqual(first, second)
        self.assertEqual(len(first), 64)

    def test_merge_policy_ignores_unknown_keys(self) -> None:
        policy = merge_policy({"ssl_warn_days": 30, "unknown": 1})
        self.assertEqual(policy["ssl_warn_days"], 30)
        self.assertNotIn("unknown", policy)


if __name__ == "__main__":
    unittest.main()
