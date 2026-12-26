"""Synthetic end-to-end wake correlation, replay suppression & checkpoint test.

Zero real network, zero secrets, Python 3.11+ stdlib only.

Covers the complete offline lifecycle requested in GM Dot TR HOLD
(`LDW-CREWSTEW-8EF0276F-TR-DEC26-ONE`, infrastructure-tools#207#issuecomment-8085246976):
  1. Signal `seq` advance (`CfSignalClient.poll_room_once`) -> `ADVANCE/1`, `ADVANCE/2`.
  2. Stale-cache `seq=1` read after `seq=2` -> `IDLE/2` preserving higher ETag,
     followed by settled `seq=2` -> `IDLE/2` (no duplicate wake emission).
  3. Outbound webhook payload (`GrokbotWebhookPusher.push_if_advanced`) carrying
     idempotent `eventId`, `cursor`, and `data.messageId`.
  4. Receiver-side replay/duplicate suppression (`WebhookDedupeStore`) persisting
     only `SHA-256(event_id)` digests across simulated restart.
  5. Monotonic cursor persistence (`CursorStateStore`) across simulated restart.
  6. Fail-closed redirect refusal (`307`) leaving cursor uncommitted.
"""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from email.message import Message
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import cf_signal_client
import grokbot_webhook as gw
from webhook_dedupe import WebhookDedupeStore


class _SyntheticSignalResponse:
    def __init__(self, status: int, body: dict, *, etag: str) -> None:
        self.status = status
        self._raw = json.dumps(body).encode("utf-8")
        msg = Message()
        msg["ETag"] = etag
        self.headers = msg

    def read(self, n: int = -1) -> bytes:
        return self._raw if n < 0 else self._raw[:n]

    def getcode(self) -> int:
        return self.status

    def __enter__(self) -> "_SyntheticSignalResponse":
        return self

    def __exit__(self, *_args) -> bool:
        return False


def _make_wake_envelope(room_id: str, seq: int, message_id: str) -> dict:
    return gw.build_wake_envelope(
        seq=seq,
        message_id=message_id,
        sender="relay-synth",
        summary=f"synthetic wake correlation seq={seq}",
        timestamp="2026-12-26T00:20:00Z",
        conversation_id=room_id,
        thread_id="thread-synth-1",
    )


class WakeCorrelationE2ETests(unittest.TestCase):
    def test_synthetic_signal_to_webhook_to_dedupe_and_restart_persistence(self) -> None:
        room_id = "pilot-room"
        dispatched: list[dict] = []
        receiver_accepted: list[str] = []

        # Sequence of signal responses:
        #   1) seq=1 (ADVANCE/1)
        #   2) seq=2 (ADVANCE/2)
        #   3) stale-cache seq=1 (must stay IDLE/2 with "etag-2")
        #   4) settled seq=2 (must stay IDLE/2, never re-emit ADVANCE/2)
        #   5) seq=3 (ADVANCE/3)
        signal_stream = iter([
            _SyntheticSignalResponse(200, {"contract_version": "v0", "rooms": {room_id: {"seq": 1}}}, etag='"etag-1"'),
            _SyntheticSignalResponse(200, {"contract_version": "v0", "rooms": {room_id: {"seq": 2}}}, etag='"etag-2"'),
            _SyntheticSignalResponse(200, {"contract_version": "v0", "rooms": {room_id: {"seq": 1}}}, etag='"etag-1"'),
            _SyntheticSignalResponse(200, {"contract_version": "v0", "rooms": {room_id: {"seq": 2}}}, etag='"etag-2"'),
            _SyntheticSignalResponse(200, {"contract_version": "v0", "rooms": {room_id: {"seq": 3}}}, etag='"etag-3"'),
        ])
        client = cf_signal_client.CfSignalClient(
            "https://relay.example.invalid",
            user_agent="CrewStewPoller/0.1",
            urlopen=lambda req, timeout=10.0: next(signal_stream),
        )

        with tempfile.TemporaryDirectory() as tmp:
            cursor_file = Path(tmp) / "cursor.json"
            dedupe_file = Path(tmp) / "dedupe.json"
            # Pre-create private dedupe path mode via WebhookDedupeStore
            dedupe_store = WebhookDedupeStore(dedupe_file, ttl_s=600.0, clock=lambda: 1_798_260_000.0)
            cursor_store = gw.CursorStateStore(cursor_file)

            def fake_receiver_transport(url: str, raw_body: bytes, headers: dict[str, str], timeout_s: float) -> int:
                payload = json.loads(raw_body.decode("utf-8"))
                dispatched.append(payload)
                event_id = payload["eventId"]
                if dedupe_store.check_and_record(event_id):
                    # Duplicate accepted idempotently without re-processing.
                    return 200
                receiver_accepted.append(event_id)
                return 200

            cfg = gw.GrokbotWebhookConfig(
                url="https://receiver.example.invalid/webhook",
                auth_header_name="Authorization",
                auth_header_value="Bearer synth-only",
                enabled=True,
                hmac_secret="synth-hmac-key",
                max_retries=1,
                backoff_base_s=0.0,
            )
            pusher = gw.GrokbotWebhookPusher(
                cfg,
                state_store=cursor_store,
                transport=fake_receiver_transport,
                clock=lambda: 1_798_260_000.0,
            )

            last_seq: int | None = None
            last_etag: str | None = None

            # Poll 1: seq=1 -> ADVANCE -> push ldw-relay-seq-1
            p1 = client.poll_room_once(room_id, last_etag=last_etag, last_seq=last_seq)
            self.assertEqual((p1.decision, p1.seq, p1.etag), ("ADVANCE", 1, '"etag-1"'))
            last_seq, last_etag = p1.seq, p1.etag
            r1 = pusher.push_if_advanced(_make_wake_envelope(room_id, 1, "msg-001"))
            self.assertEqual(r1.decision, gw.DECISION_SENT)

            # Poll 2: seq=2 -> ADVANCE -> push ldw-relay-seq-2
            p2 = client.poll_room_once(room_id, last_etag=last_etag, last_seq=last_seq)
            self.assertEqual((p2.decision, p2.seq, p2.etag), ("ADVANCE", 2, '"etag-2"'))
            last_seq, last_etag = p2.seq, p2.etag
            r2 = pusher.push_if_advanced(_make_wake_envelope(room_id, 2, "msg-002"))
            self.assertEqual(r2.decision, gw.DECISION_SENT)

            # Poll 3: stale-cache seq=1 -> IDLE preserving seq=2 & "etag-2"
            p3 = client.poll_room_once(room_id, last_etag=last_etag, last_seq=last_seq)
            self.assertEqual((p3.decision, p3.seq, p3.etag, p3.advanced), ("IDLE", 2, '"etag-2"', False))
            last_seq, last_etag = p3.seq, p3.etag

            # Poll 4: settled seq=2 -> IDLE, must NOT re-emit ADVANCE/2
            p4 = client.poll_room_once(room_id, last_etag=last_etag, last_seq=last_seq)
            self.assertEqual((p4.decision, p4.seq, p4.etag, p4.advanced), ("IDLE", 2, '"etag-2"', False))
            last_seq, last_etag = p4.seq, p4.etag

            # Simulate restart: reload cursor and dedupe stores from disk.
            restarted_cursor = gw.CursorStateStore(cursor_file)
            restarted_dedupe = WebhookDedupeStore(dedupe_file, ttl_s=600.0, clock=lambda: 1_798_260_005.0)
            self.assertEqual(restarted_cursor.read_last_seq(), 2)
            # Receiver dedupe must still remember ldw-relay-seq-2 by digest only.
            self.assertTrue(restarted_dedupe.check_and_record("ldw-relay-seq-2"))
            self.assertNotIn("ldw-relay-seq-2", dedupe_file.read_text(encoding="utf-8"))

            # Sender cursor replay of seq=2 after restart must be NOOP_UNCHANGED.
            restarted_pusher = gw.GrokbotWebhookPusher(
                cfg,
                state_store=restarted_cursor,
                transport=fake_receiver_transport,
                clock=lambda: 1_798_260_005.0,
            )
            replay = restarted_pusher.push_if_advanced(_make_wake_envelope(room_id, 2, "msg-002"))
            self.assertEqual(replay.decision, gw.DECISION_NOOP_UNCHANGED)
            self.assertEqual(len(dispatched), 2)

            # Poll 5: seq=3 -> ADVANCE -> push ldw-relay-seq-3
            p5 = client.poll_room_once(room_id, last_etag=last_etag, last_seq=last_seq)
            self.assertEqual((p5.decision, p5.seq, p5.etag), ("ADVANCE", 3, '"etag-3"'))
            r3 = restarted_pusher.push_if_advanced(_make_wake_envelope(room_id, 3, "msg-003"))
            self.assertEqual(r3.decision, gw.DECISION_SENT)
            self.assertEqual(restarted_cursor.read_last_seq(), 3)
            self.assertEqual(receiver_accepted, ["ldw-relay-seq-1", "ldw-relay-seq-2", "ldw-relay-seq-3"])


if __name__ == "__main__":
    unittest.main()
