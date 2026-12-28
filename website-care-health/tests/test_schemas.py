"""Schema normalization tests."""

from __future__ import annotations

import unittest
from pathlib import Path

from website_care_health.schemas import SchemaError, normalize_input, normalize_input_text
from website_care_health.strict_json import StrictJsonError, loads_strict

from helpers import load_fixture


class SchemaTests(unittest.TestCase):
    def test_healthy_fixture_normalizes(self) -> None:
        snapshot = normalize_input(load_fixture("healthy.json"))
        self.assertEqual(snapshot["client_id"], "acme-bakery")
        self.assertEqual(snapshot["http_probes"][0]["status_code"], 200)
        self.assertEqual(snapshot["dns_snapshots"][0]["current"]["SPF"][:6], "v=spf1")
        self.assertGreater(snapshot["tls_checks"][0]["days_remaining"], 21)

    def test_domscan_aliases_normalize(self) -> None:
        snapshot = normalize_input(load_fixture("domscan_drop.json"))
        self.assertEqual(snapshot["domscan"]["security_score"], 72.0)
        self.assertEqual(snapshot["domscan"]["previous_security_score"], 92.0)
        self.assertEqual(snapshot["domscan"]["findings"][0]["id"], "missing-hsts")

    def test_zerorank_aliases_normalize(self) -> None:
        snapshot = normalize_input(load_fixture("zerorank_drop.json"))
        keyword = snapshot["zerorank"]["keywords"][0]
        self.assertEqual(keyword["keyword"], "bakery port royal")
        self.assertEqual(keyword["rank"], 14)
        self.assertEqual(keyword["previous_rank"], 2)

    def test_spf_and_dmarc_extracted_from_txt(self) -> None:
        raw = load_fixture("healthy.json")
        current = raw["dns_snapshots"][0]["current"]
        del current["SPF"]
        del current["DMARC"]
        current["TXT"].append("v=DMARC1; p=none")
        snapshot = normalize_input(raw)
        records = snapshot["dns_snapshots"][0]["current"]
        self.assertTrue(records["SPF"].lower().startswith("v=spf1"))
        self.assertTrue(records["DMARC"].lower().startswith("v=dmarc1"))

    def test_rejects_duplicate_json_keys(self) -> None:
        with self.assertRaises(StrictJsonError):
            loads_strict('{"a":1,"a":2}')

    def test_rejects_unsupported_schema(self) -> None:
        raw = load_fixture("healthy.json")
        raw["schema"] = "other"
        with self.assertRaises(SchemaError):
            normalize_input(raw)

    def test_normalize_input_text_round_trip(self) -> None:
        fixture = Path(__file__).resolve().parents[1] / "fixtures" / "healthy.json"
        snapshot = normalize_input_text(fixture.read_text(encoding="utf-8"))
        self.assertEqual(snapshot["site_id"], "www.acmebakery.example")


if __name__ == "__main__":
    unittest.main()
