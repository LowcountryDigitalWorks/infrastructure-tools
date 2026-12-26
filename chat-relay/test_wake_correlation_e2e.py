"""Synthetic end-to-end wake correlation, replay suppression & checkpoint test.

Zero real network, zero secrets, Python 3.11+ stdlib only.

Covers the complete offline lifecycle requested in GM Dot TR HOLD
(`LDW-CREWSTEW-8EF0276F-TR-DEC26-ONE`, infrastructure-tools#207#issuecomment-8085246976)
and the receiver correlation addendum (`BO#470#issuecomment-8087238506`):
  1. Signal `seq` advance (`CfSignalClient.poll_room_once`) -> `ADVANCE/1`, `ADVANCE/2`.
  2. Stale-cache `seq=1` read after `seq=2` -> `IDLE/2` preserving higher ETag,
     followed by settled `seq=2` -> `IDLE/2` (no duplicate wake emission).
  3. Outbound webhook payload (`GrokbotWebhookPusher.push_if_advanced`) carrying
     idempotent `eventId`, `cursor`, and `data.messageId`.
  4. Receiver-side replay/duplicate suppression (`WebhookDedupeStore`) persisting
     only `SHA-256(event_id)` digests across simulated restart.
  5. Durable receiver correlation (`ReceiverCorrelationStore`) enforcing
     `RECEIVED -> ACK -> START -> TERMINAL -> REPLY` with `duplicate_count`
     and pre-dispatch rollback vs. post-dispatch recovery classification.
  6. Monotonic cursor persistence (`CursorStateStore`) across simulated restart.
"""
from __future__ import annotations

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
from receiver_correlation import (
    RECOVERY_POST_DISPATCH_PENDING,
    RECOVERY_POST_DISPATCH_TERMINAL,
    RECOVERY_PRE_DISPATCH_ROLLBACK,
    STAGE_ACK,
    STAGE_RECEIVED,
    STAGE_REPLY,
    STAGE_START,
    STAGE_TERMINAL,
    ReceiverCorrelationStore,
)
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
            dedupe_store = WebhookDedupeStore(dedupe_file, ttl_s=600.0, clock=lambda: 1_798_260_000.0)
            cursor_store = gw.CursorStateStore(cursor_file)

            def fake_receiver_transport(url: str, raw_body: bytes, headers: dict[str, str], timeout_s: float) -> int:
                payload = json.loads(raw_body.decode("utf-8"))
                dispatched.append(payload)
                event_id = payload["eventId"]
                if dedupe_store.check_and_record(event_id):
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

            p1 = client.poll_room_once(room_id, last_etag=last_etag, last_seq=last_seq)
            self.assertEqual((p1.decision, p1.seq, p1.etag), ("ADVANCE", 1, '"etag-1"'))
            last_seq, last_etag = p1.seq, p1.etag
            r1 = pusher.push_if_advanced(_make_wake_envelope(room_id, 1, "msg-001"))
            self.assertEqual(r1.decision, gw.DECISION_SENT)

            p2 = client.poll_room_once(room_id, last_etag=last_etag, last_seq=last_seq)
            self.assertEqual((p2.decision, p2.seq, p2.etag), ("ADVANCE", 2, '"etag-2"'))
            last_seq, last_etag = p2.seq, p2.etag
            r2 = pusher.push_if_advanced(_make_wake_envelope(room_id, 2, "msg-002"))
            self.assertEqual(r2.decision, gw.DECISION_SENT)

            p3 = client.poll_room_once(room_id, last_etag=last_etag, last_seq=last_seq)
            self.assertEqual((p3.decision, p3.seq, p3.etag, p3.advanced), ("IDLE", 2, '"etag-2"', False))
            last_seq, last_etag = p3.seq, p3.etag

            p4 = client.poll_room_once(room_id, last_etag=last_etag, last_seq=last_seq)
            self.assertEqual((p4.decision, p4.seq, p4.etag, p4.advanced), ("IDLE", 2, '"etag-2"', False))
            last_seq, last_etag = p4.seq, p4.etag

            restarted_cursor = gw.CursorStateStore(cursor_file)
            restarted_dedupe = WebhookDedupeStore(dedupe_file, ttl_s=600.0, clock=lambda: 1_798_260_005.0)
            self.assertEqual(restarted_cursor.read_last_seq(), 2)
            self.assertTrue(restarted_dedupe.check_and_record("ldw-relay-seq-2"))
            self.assertNotIn("ldw-relay-seq-2", dedupe_file.read_text(encoding="utf-8"))

            restarted_pusher = gw.GrokbotWebhookPusher(
                cfg,
                state_store=restarted_cursor,
                transport=fake_receiver_transport,
                clock=lambda: 1_798_260_005.0,
            )
            replay = restarted_pusher.push_if_advanced(_make_wake_envelope(room_id, 2, "msg-002"))
            self.assertEqual(replay.decision, gw.DECISION_NOOP_UNCHANGED)
            self.assertEqual(len(dispatched), 2)

            p5 = client.poll_room_once(room_id, last_etag=last_etag, last_seq=last_seq)
            self.assertEqual((p5.decision, p5.seq, p5.etag), ("ADVANCE", 3, '"etag-3"'))
            r3 = restarted_pusher.push_if_advanced(_make_wake_envelope(room_id, 3, "msg-003"))
            self.assertEqual(r3.decision, gw.DECISION_SENT)
            self.assertEqual(restarted_cursor.read_last_seq(), 3)
            self.assertEqual(receiver_accepted, ["ldw-relay-seq-1", "ldw-relay-seq-2", "ldw-relay-seq-3"])

    def test_pre_dispatch_rollback_vs_post_dispatch_recovery_and_restart_suppression(self) -> None:
        now = [1_798_261_000.0]

        def clock() -> float:
            now[0] += 1.0
            return now[0]

        with tempfile.TemporaryDirectory() as tmp:
            cursor_file = Path(tmp) / "cursor.json"
            dedupe_file = Path(tmp) / "dedupe.json"
            corr_file = Path(tmp) / "correlation.json"

            cursor_store = gw.CursorStateStore(cursor_file)
            dedupe_store = WebhookDedupeStore(dedupe_file, ttl_s=600.0, clock=clock)
            corr_store = ReceiverCorrelationStore(corr_file, clock=clock)

            # Phase A: Pre-dispatch rollback (disabled -> zero network, cursor -1, safe to roll back).
            disabled_cfg = gw.GrokbotWebhookConfig(
                url="https://receiver.example.invalid/webhook",
                auth_header_name="Authorization",
                auth_header_value="Bearer synth-only",
                enabled=False,
                hmac_secret="synth-hmac-key",
            )
            disabled_pusher = gw.GrokbotWebhookPusher(
                disabled_cfg,
                state_store=cursor_store,
                transport=lambda *_: self.fail("must not dispatch when disabled"),
                clock=clock,
            )
            env1 = _make_wake_envelope("pilot-room", 1, "msg-rb-1")
            res_disabled = disabled_pusher.push_if_advanced(env1)
            self.assertEqual(res_disabled.decision, gw.DECISION_DISABLED)
            self.assertEqual(cursor_store.read_last_seq(), -1)
            pre = corr_store.evaluate_recovery_state(env1["eventId"], sender_dispatched=False)
            self.assertEqual(pre["classification"], RECOVERY_PRE_DISPATCH_ROLLBACK)
            self.assertTrue(pre["safe_to_rollback"])

            # Phase B: Post-dispatch 200 OK -> RECEIVED only (NOT execution).
            sent_count = [0]

            def receiver_transport(_url: str, raw_body: bytes, _headers: dict[str, str], _timeout: float) -> int:
                sent_count[0] += 1
                payload = json.loads(raw_body.decode("utf-8"))
                eid = payload["eventId"]
                dedupe_store.check_and_record(eid)
                corr_store.record_receipt(eid)
                return 200

            enabled_cfg = gw.GrokbotWebhookConfig(
                url="https://receiver.example.invalid/webhook",
                auth_header_name="Authorization",
                auth_header_value="Bearer synth-only",
                enabled=True,
                hmac_secret="synth-hmac-key",
                max_retries=0,
                backoff_base_s=0.0,
            )
            pusher = gw.GrokbotWebhookPusher(
                enabled_cfg,
                state_store=cursor_store,
                transport=receiver_transport,
                clock=clock,
            )
            res_sent = pusher.push_if_advanced(env1)
            self.assertEqual(res_sent.decision, gw.DECISION_SENT)
            self.assertEqual(sent_count[0], 1)

            # Simulate restart across all 3 stores.
            restarted_cursor = gw.CursorStateStore(cursor_file)
            restarted_dedupe = WebhookDedupeStore(dedupe_file, ttl_s=600.0, clock=clock)
            restarted_corr = ReceiverCorrelationStore(corr_file, clock=clock)

            post = restarted_corr.evaluate_recovery_state(env1["eventId"], sender_dispatched=True)
            self.assertEqual(post["classification"], RECOVERY_POST_DISPATCH_PENDING)
            self.assertEqual(post["stage"], STAGE_RECEIVED)
            self.assertFalse(post["safe_to_rollback"])
            self.assertFalse(post["safe_to_blind_retry"])

            # Replay after restart is suppressed on sender AND counted on receiver.
            restarted_pusher = gw.GrokbotWebhookPusher(
                enabled_cfg,
                state_store=restarted_cursor,
                transport=receiver_transport,
                clock=clock,
            )
            replay = restarted_pusher.push_if_advanced(env1)
            self.assertEqual(replay.decision, gw.DECISION_NOOP_UNCHANGED)
            self.assertEqual(sent_count[0], 1)
            self.assertTrue(restarted_dedupe.check_and_record(env1["eventId"]))
            dup_receipt = restarted_corr.record_receipt(env1["eventId"])
            self.assertTrue(dup_receipt.duplicate)
            self.assertEqual(dup_receipt.duplicate_count, 1)
            self.assertEqual(dup_receipt.stage, STAGE_RECEIVED)

            # Receiver completes ACK -> START -> TERMINAL -> REPLY post-restart.
            restarted_corr.advance_stage(env1["eventId"], STAGE_ACK)
            restarted_corr.advance_stage(env1["eventId"], STAGE_START)
            restarted_corr.advance_stage(env1["eventId"], STAGE_TERMINAL, terminal_status="COMPLETED")
            restarted_corr.advance_stage(env1["eventId"], STAGE_REPLY)

            term = restarted_corr.evaluate_recovery_state(env1["eventId"], sender_dispatched=True)
            self.assertEqual(term["classification"], RECOVERY_POST_DISPATCH_TERMINAL)
            self.assertEqual(term["terminal_status"], "COMPLETED")
            self.assertEqual(term["duplicate_count"], 1)


if __name__ == "__main__":
    unittest.main()
