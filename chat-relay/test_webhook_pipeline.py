"""Unit tests for offline webhook_pipeline.py (zero network, zero secrets)."""
from __future__ import annotations

import base64
import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path

from event_signal import EventSignaler
from relay_observability import JsonlEventSink
from webhook_dedupe import WebhookDedupeStore
from webhook_pipeline import process_bearer_webhook, process_standard_webhook
from webhook_verify import sign_standard_webhook


class TestWebhookPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ldw-wh-pipe-")
        self.root = Path(self._tmp.name)
        self.secret = "whsec_" + base64.b64encode(b"unit-test-secret-material-32byte").decode("ascii")
        self.now_ts = int(time.time())
        self.body = b'{"event":"synthetic_ping"}'

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _std_headers(self, wid: str, *, sig_override: str | None = None, ts: int | None = None) -> dict[str, str]:
        use_ts = self.now_ts if ts is None else ts
        sig = sig_override or sign_standard_webhook(
            webhook_id=wid,
            webhook_timestamp=use_ts,
            raw_body=self.body,
            secret=self.secret,
        )
        return {
            "webhook-id": wid,
            "webhook-timestamp": str(use_ts),
            "webhook-signature": sig,
        }

    def test_standard_webhook_accepts_dedupes_and_emits_signal(self) -> None:
        dedupe = WebhookDedupeStore(self.root / "dedupe.json", ttl_s=3600, max_entries=50)
        sig = EventSignaler()
        sig_path = self.root / "signal.json"
        sink = JsonlEventSink(maxlen=20)

        headers = self._std_headers("msg-pipe-1")
        r1 = process_standard_webhook(
            headers=headers,
            raw_body=self.body,
            secret=self.secret,
            dedupe_store=dedupe,
            signaler=sig,
            target_principal="grokbot",
            room_id="ingress-a",
            seq=10,
            signal_path=sig_path,
            audit_sink=sink,
            now=float(self.now_ts),
        )
        self.assertTrue(r1["accepted"])
        self.assertEqual(r1["status_code"], 202)
        self.assertFalse(r1["duplicate"])
        self.assertTrue(r1["signal_emitted"])
        self.assertEqual(r1["signal_seq"], 10)
        self.assertEqual(r1["wake_authority"], "NONE")
        self.assertTrue(sig_path.exists())

        snap = json.loads(sig_path.read_text(encoding="utf-8"))
        self.assertEqual(snap["rooms"]["ingress-a"]["seq"], 10)
        self.assertEqual(snap["wake_authority"], "NONE")

        # Exact replay is suppressed (200) and does NOT emit a second signal.
        r2 = process_standard_webhook(
            headers=headers,
            raw_body=self.body,
            secret=self.secret,
            dedupe_store=dedupe,
            signaler=sig,
            target_principal="grokbot",
            room_id="ingress-a",
            seq=11,
            signal_path=sig_path,
            audit_sink=sink,
            now=float(self.now_ts),
        )
        self.assertTrue(r2["accepted"])
        self.assertEqual(r2["status_code"], 200)
        self.assertTrue(r2["duplicate"])
        self.assertFalse(r2["signal_emitted"])
        self.assertEqual(r2["reason"], "DUPLICATE_SUPPRESSED")
        self.assertEqual(len(sink.snapshot()), 2)

        # Confirm zero raw payload or secret leaked into audit log.
        raw_log = "\n".join(sink.lines())
        self.assertNotIn("synthetic_ping", raw_log)
        self.assertNotIn(self.secret, raw_log)

    def test_standard_webhook_rejects_bad_signature_and_stale_timestamp(self) -> None:
        sink = JsonlEventSink(maxlen=10)
        bad = self._std_headers("msg-bad", sig_override="v1,AAAA")
        r_bad = process_standard_webhook(
            headers=bad,
            raw_body=self.body,
            secret=self.secret,
            audit_sink=sink,
            now=float(self.now_ts),
        )
        self.assertFalse(r_bad["accepted"])
        self.assertEqual(r_bad["status_code"], 401)
        self.assertEqual(r_bad["reason"], "WEBHOOK_SIGNATURE_INVALID")
        self.assertFalse(r_bad["signal_emitted"])

        stale = self._std_headers("msg-stale", ts=self.now_ts - 900)
        r_stale = process_standard_webhook(
            headers=stale,
            raw_body=self.body,
            secret=self.secret,
            audit_sink=sink,
            now=float(self.now_ts),
        )
        self.assertFalse(r_stale["accepted"])
        self.assertEqual(r_stale["reason"], "WEBHOOK_TIMESTAMP_SKEW")

    def test_bearer_webhook_pipeline_accepts_and_dedupes(self) -> None:
        token = "synthetic-bearer-token-value-only"
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        dedupe = WebhookDedupeStore(self.root / "bearer_dedupe.json", ttl_s=3600, max_entries=50)
        sig = EventSignaler()

        headers = {
            "Authorization": f"Bearer {token}",
            "X-Event-Id": "bearer-evt-1",
        }
        r1 = process_bearer_webhook(
            headers=headers,
            raw_body=self.body,
            expected_token_sha256s=[digest],
            dedupe_store=dedupe,
            signaler=sig,
            target_principal="grokbot",
            room_id="ingress-b",
            seq=3,
        )
        self.assertTrue(r1["accepted"])
        self.assertEqual(r1["status_code"], 202)
        self.assertTrue(r1["signal_emitted"])
        self.assertEqual(r1["wake_authority"], "NONE")

        r2 = process_bearer_webhook(
            headers=headers,
            raw_body=self.body,
            expected_token_sha256s=[digest],
            dedupe_store=dedupe,
            signaler=sig,
            target_principal="grokbot",
            room_id="ingress-b",
            seq=4,
        )
        self.assertTrue(r2["duplicate"])
        self.assertEqual(r2["status_code"], 200)
        self.assertFalse(r2["signal_emitted"])

        r_bad = process_bearer_webhook(
            headers={"Authorization": "Bearer wrong-token", "X-Event-Id": "bearer-evt-2"},
            raw_body=self.body,
            expected_token_sha256s=[digest],
        )
        self.assertFalse(r_bad["accepted"])
        self.assertEqual(r_bad["status_code"], 401)
        self.assertEqual(r_bad["reason"], "WEBHOOK_AUTH_INVALID")


if __name__ == "__main__":
    unittest.main()
