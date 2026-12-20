"""Unit tests for zero-dep structured JSONL observability helper."""
from __future__ import annotations

import json
import unittest

from relay_observability import (
    OBSERVABILITY_SCHEMA,
    REDACTED_VALUE,
    JsonlEventSink,
    format_event_jsonl,
    new_correlation_id,
    redact_sensitive,
)


class RelayObservabilityTests(unittest.TestCase):
    def test_correlation_id_is_unique_32_hex(self) -> None:
        a = new_correlation_id()
        b = new_correlation_id()
        self.assertEqual(len(a), 32)
        self.assertEqual(len(b), 32)
        self.assertNotEqual(a, b)
        int(a, 16)
        int(b, 16)

    def test_redact_sensitive_masks_keys_and_token_patterns(self) -> None:
        raw = {
            "room_id": "ops-room",
            "api_token": "should-not-appear",
            "nested": {
                "Authorization": "Bearer supersecretvalue1234",
                "note": "leaked ghp_1234567890abcdefghijklmnop and xoxb-1234567890-abcdef",
                "wh": "whsec_abcdef123456",
                "custom": "my-runtime-secret-xyz",
            },
            "list": ["ok", "sk-1234567890abcdef1234"],
        }
        redacted = redact_sensitive(raw, extra_secrets=("my-runtime-secret-xyz",))
        self.assertEqual(redacted["room_id"], "ops-room")
        self.assertEqual(redacted["api_token"], REDACTED_VALUE)
        self.assertEqual(redacted["nested"]["Authorization"], REDACTED_VALUE)
        self.assertNotIn("ghp_1234567890", redacted["nested"]["note"])
        self.assertNotIn("xoxb-1234567890", redacted["nested"]["note"])
        self.assertNotIn("whsec_abcdef123456", redacted["nested"]["wh"])
        self.assertEqual(redacted["nested"]["custom"], REDACTED_VALUE)
        self.assertEqual(redacted["list"][0], "ok")
        self.assertEqual(redacted["list"][1], REDACTED_VALUE)

    def test_format_event_jsonl_prevents_log_injection(self) -> None:
        line = format_event_jsonl(
            "message.persisted",
            correlation_id="cid-123",
            level="info",
            component="event_signal",
            fields={"room_id": "ops\nforged_line=true", "seq": 7},
            clock=lambda: 1700000000.5,
        )
        self.assertNotIn("\n", line)
        parsed = json.loads(line)
        self.assertEqual(parsed["schema"], OBSERVABILITY_SCHEMA)
        self.assertEqual(parsed["level"], "INFO")
        self.assertEqual(parsed["component"], "event_signal")
        self.assertEqual(parsed["event"], "message.persisted")
        self.assertEqual(parsed["correlation_id"], "cid-123")
        self.assertEqual(parsed["wake_authority"], "NONE")
        self.assertEqual(parsed["ts"], 1700000000.5)
        self.assertEqual(parsed["fields"]["seq"], 7)

    def test_format_event_jsonl_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            format_event_jsonl("BAD EVENT NAME")
        with self.assertRaises(ValueError):
            format_event_jsonl("ok", level="TRACE")
        with self.assertRaises(ValueError):
            format_event_jsonl("ok", component="Bad Component")

    def test_jsonl_event_sink_is_bounded_and_redacts(self) -> None:
        sink = JsonlEventSink(maxlen=2, extra_secrets=("top-secret-token",), clock=lambda: 1.0)
        sink.emit("event.one", fields={"msg": "top-secret-token"})
        sink.emit("event.two", fields={"seq": 2})
        sink.emit("event.three", fields={"seq": 3})
        snap = sink.snapshot()
        self.assertEqual(len(snap), 2)
        self.assertEqual([item["event"] for item in snap], ["event.two", "event.three"])
        self.assertEqual(len(sink.lines()), 2)
        sink.clear()
        self.assertEqual(sink.snapshot(), [])


if __name__ == "__main__":
    unittest.main()
