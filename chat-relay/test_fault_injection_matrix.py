"""End-to-end fault-injection matrix across LDW Chat Relay hardening layers.

Verifies fail-closed invariants without external dependencies, network traffic,
real secrets, or standing listeners:
1. Poison / tampered webhook payload & oversized bearer body rejection.
2. Stale webhook timestamp skew rejection.
3. Persistent webhook replay suppression across restart (`webhook_dedupe.py`).
4. Tampered/corrupted `FileBackedSnapshotWitness` fail-closed `WitnessHoldError`.
5. Witness clock/sequence regression fail-closed `WitnessHoldError`.
6. Invalid bearer token rejection on both `verify_bearer_webhook` and `FrontDoorBearerAdapter`.
7. Advisory lock contention returns `423 LOCK_TIMEOUT`.
8. Stage 4 mid-batch restart with persisted digest-only dedupe state.
9. Stage 3 registry invariant: all admitted bindings stay `poll_only` / `wake_authority="NONE"`.
"""
from __future__ import annotations

import base64
import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from frontdoor_bearer import BearerRoleBinding, FrontDoorBearerAdapter, digest_bearer_token
from posix_open_safe import advisory_file_lock
from relay_common import RelayError
from snapshot_witness import FileBackedSnapshotWitness, WitnessCheckpoint, WitnessHoldError
from stage3_adapters import default_participant_registry
from stage4_triggers import Stage4TriggerCoordinator
from webhook_dedupe import WebhookDedupeStore
from webhook_verify import sign_standard_webhook, verify_bearer_webhook, verify_standard_webhook


class _Clock:
    def __init__(self, t: float = 1_800_000_000.0) -> None:
        self.t = float(t)

    def __call__(self) -> float:
        return self.t


class FaultInjectionMatrixTests(unittest.TestCase):
    def test_poison_webhook_tampered_byte_and_oversized_bearer(self) -> None:
        secret = "whsec_" + base64.b64encode(b"a" * 32).decode("ascii")
        now = 1_800_000_000
        body = b'{"room":"ops","seq":1}'
        sig = sign_standard_webhook(
            webhook_id="wh-poison-1", webhook_timestamp=now, raw_body=body, secret=secret
        )
        headers = {
            "webhook-id": "wh-poison-1",
            "webhook-timestamp": str(now),
            "webhook-signature": sig,
        }
        with self.assertRaises(RelayError) as ctx:
            verify_standard_webhook(
                headers=headers, raw_body=body + b" ", secret=secret, now=now
            )
        self.assertEqual(ctx.exception.status, 401)

        digest = hashlib.sha256(b"tok-matrix").hexdigest()
        with self.assertRaises(RelayError) as ctx_big:
            verify_bearer_webhook(
                headers={"Authorization": "Bearer tok-matrix"},
                raw_body=b"x" * 20000,
                expected_token_sha256s=[digest],
                max_body_bytes=16384,
            )
        self.assertEqual(ctx_big.exception.status, 413)

    def test_stale_webhook_timestamp_rejected(self) -> None:
        secret = "whsec_" + base64.b64encode(b"b" * 32).decode("ascii")
        now = 1_800_000_000
        stale_ts = now - 301
        body = b'{"event":"stale"}'
        sig = sign_standard_webhook(
            webhook_id="wh-stale-1", webhook_timestamp=stale_ts, raw_body=body, secret=secret
        )
        with self.assertRaises(RelayError) as ctx:
            verify_standard_webhook(
                headers={
                    "webhook-id": "wh-stale-1",
                    "webhook-timestamp": str(stale_ts),
                    "webhook-signature": sig,
                },
                raw_body=body,
                secret=secret,
                now=now,
                tolerance_s=300,
            )
        self.assertEqual(ctx.exception.code, "WEBHOOK_TIMESTAMP_SKEW")

    def test_corrupted_and_regressed_snapshot_witness_hold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wpath = Path(tmp) / "witness.json"
            w = FileBackedSnapshotWitness(wpath)
            cp1 = WitnessCheckpoint(epoch=1, seq=5, state_mac_digest="1" * 64, wall_high_ms=100_000)
            w.commit(None, cp1)

            # Sequence regression must fail closed.
            cp_regress = WitnessCheckpoint(epoch=1, seq=4, state_mac_digest="2" * 64, wall_high_ms=101_000)
            with self.assertRaises(WitnessHoldError):
                w.commit(5, cp_regress)

            # Corrupted witness JSON on disk must fail closed on reload.
            wpath.write_text("{corrupt", encoding="utf-8")
            if os.name == "posix":
                os.chmod(wpath, 0o600)
            with self.assertRaises(WitnessHoldError):
                FileBackedSnapshotWitness(wpath)

    def test_invalid_bearer_rejected_across_frontdoor_and_webhook(self) -> None:
        digest = hashlib.sha256(b"real-synthetic-token").hexdigest()
        with self.assertRaises(RelayError) as ctx1:
            verify_bearer_webhook(
                headers={"Authorization": "Bearer wrong-token"},
                raw_body=b"{}",
                expected_token_sha256s=[digest],
            )
        self.assertEqual(ctx1.exception.status, 401)

        binding = BearerRoleBinding(
            role="gm-dot",
            principal_id="gm-dot",
            token_sha256=digest_bearer_token("real-synthetic-token"),
            allowed_rooms=frozenset({"room-alpha"}),
        )
        adapter = FrontDoorBearerAdapter(bindings=[binding])
        with self.assertRaises(RelayError) as ctx2:
            adapter.verify_and_authorize(
                claimed_role="gm-dot",
                authorization_header="Bearer wrong-token",
                raw_json_bytes=b'{"room_id":"room-alpha","body":"hi"}',
            )
        self.assertEqual(ctx2.exception.status, 401)

    def test_lock_contention_returns_423_timeout(self) -> None:
        if os.name != "posix":
            self.skipTest("fcntl.flock contention check requires POSIX")
        with tempfile.TemporaryDirectory() as tmp:
            lpath = Path(tmp) / "busy.lock"
            with advisory_file_lock(lpath, timeout_s=0.5):
                with self.assertRaises(RelayError) as ctx:
                    with advisory_file_lock(lpath, timeout_s=0.05, poll_interval_s=0.01):
                        self.fail("Nested lock acquisition should time out")
                self.assertEqual(ctx.exception.status, 423)
                self.assertEqual(ctx.exception.code, "LOCK_TIMEOUT")

    def test_webhook_replay_suppressed_across_restart_and_registry_invariant(self) -> None:
        clock = _Clock()
        with tempfile.TemporaryDirectory() as tmp:
            dpath = Path(tmp) / "wh_dedupe.json"
            s1 = WebhookDedupeStore(dpath, ttl_s=600, max_entries=10, clock=clock)
            self.assertFalse(s1.check_and_record("replay-matrix-id"))
            s2 = WebhookDedupeStore(dpath, ttl_s=600, max_entries=10, clock=clock)
            self.assertTrue(s2.check_and_record("replay-matrix-id"))

        # Stage 3 invariant: all admitted bindings remain poll_only & wake NONE.
        reg = default_participant_registry()
        for binding in reg.values():
            if not binding.excluded:
                self.assertEqual(binding.adapter_mode, "poll_only")
                self.assertEqual(binding.wake_authority, "NONE")

    def test_stage4_mid_batch_restart_preserves_dedupe_suppression(self) -> None:
        clock = _Clock(1000.0)
        with tempfile.TemporaryDirectory() as tmp:
            dedupe_path = Path(tmp) / "stage4_dedupe.json"
            c1 = Stage4TriggerCoordinator(
                clock=clock,
                event_ttl_s=600.0,
                max_events=100,
                ingress_event_allowlist={"webhook"},
                ingress_sender_allowlist={"eddie"},
            )
            ev1 = c1.ingest_event(
                {
                    "event_id": "evt-restart-1",
                    "event_type": "webhook",
                    "sender": "eddie",
                    "target": "gm-dot",
                    "responsibility_id": "resp-matrix",
                    "body": "synthetic payload 1",
                }
            )
            self.assertFalse(ev1["duplicate"])
            c1.save_dedupe_state(dedupe_path)

            # Restart into fresh coordinator and reload persisted digest-only state.
            c2 = Stage4TriggerCoordinator(
                clock=clock,
                event_ttl_s=600.0,
                max_events=100,
                ingress_event_allowlist={"webhook"},
                ingress_sender_allowlist={"eddie"},
            )
            loaded = c2.load_dedupe_state(dedupe_path)
            self.assertGreaterEqual(loaded["loaded"], 1)

            dup = c2.ingest_event(
                {
                    "event_id": "evt-restart-1",
                    "event_type": "webhook",
                    "sender": "eddie",
                    "target": "gm-dot",
                    "responsibility_id": "resp-matrix",
                    "body": "synthetic payload 1",
                }
            )
            self.assertTrue(dup["duplicate"])

            fresh = c2.ingest_event(
                {
                    "event_id": "evt-restart-2",
                    "event_type": "webhook",
                    "sender": "eddie",
                    "target": "gm-dot",
                    "responsibility_id": "resp-matrix",
                    "body": "synthetic payload 2",
                }
            )
            self.assertFalse(fresh["duplicate"])


if __name__ == "__main__":
    unittest.main()
