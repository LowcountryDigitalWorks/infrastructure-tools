"""Unit tests for persistent digest-only webhook replay store (`webhook_dedupe.py`)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path

from relay_common import RelayError
from webhook_dedupe import DEDUPE_SCHEMA, WebhookDedupeStore, hash_event_id
from webhook_verify import sign_standard_webhook, verify_bearer_webhook, verify_standard_webhook


class _ManualClock:
    def __init__(self, start: float = 1_800_000_000.0) -> None:
        self.t = float(start)

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += float(seconds)


class WebhookDedupeTests(unittest.TestCase):
    def test_standard_webhook_replay_persists_across_restart_without_raw_id(self) -> None:
        secret = "whsec_" + base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")
        clock = _ManualClock()
        raw_id = "msg_sensitive_raw_id_001"
        body = b'{"event":"ping"}'
        ts = int(clock())
        sig = sign_standard_webhook(
            webhook_id=raw_id, webhook_timestamp=ts, raw_body=body, secret=secret
        )
        headers = {
            "webhook-id": raw_id,
            "webhook-timestamp": str(ts),
            "webhook-signature": sig,
        }

        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "dedupe.json"
            store1 = WebhookDedupeStore(store_path, ttl_s=600, max_entries=100, clock=clock)
            r1 = verify_standard_webhook(
                headers=headers, raw_body=body, secret=secret, now=clock(), dedupe_check=store1
            )
            self.assertTrue(r1["verified"])
            self.assertFalse(r1["duplicate"])
            self.assertEqual(r1["wake_authority"], "NONE")

            # Raw ID must never appear on disk; only its SHA-256 digest.
            raw_text = store_path.read_text(encoding="utf-8")
            self.assertNotIn(raw_id, raw_text)
            self.assertIn(hash_event_id(raw_id), raw_text)
            doc = json.loads(raw_text)
            self.assertEqual(doc["schema"], DEDUPE_SCHEMA)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(store_path).st_mode), 0o600)

            # Simulate restart with fresh store instance.
            store2 = WebhookDedupeStore(store_path, ttl_s=600, max_entries=100, clock=clock)
            r2 = verify_standard_webhook(
                headers=headers, raw_body=body, secret=secret, now=clock(), dedupe_check=store2
            )
            self.assertTrue(r2["verified"])
            self.assertTrue(r2["duplicate"])

    def test_bearer_webhook_replay_blocked_and_ttl_expires(self) -> None:
        token = "synthetic-bearer-token-only"
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        clock = _ManualClock()
        headers = {"Authorization": f"Bearer {token}", "X-Event-Id": "evt-001"}
        body = b'{"ok":true}'

        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "bearer_dedupe.json"
            store = WebhookDedupeStore(store_path, ttl_s=300, max_entries=10, clock=clock)
            first = verify_bearer_webhook(
                headers=headers,
                raw_body=body,
                expected_token_sha256s=[digest],
                dedupe_check=store,
            )
            self.assertFalse(first["duplicate"])
            second = verify_bearer_webhook(
                headers=headers,
                raw_body=body,
                expected_token_sha256s=[digest],
                dedupe_check=store,
            )
            self.assertTrue(second["duplicate"])

            clock.advance(301.0)
            after_ttl = verify_bearer_webhook(
                headers=headers,
                raw_body=body,
                expected_token_sha256s=[digest],
                dedupe_check=store,
            )
            self.assertFalse(after_ttl["duplicate"])

    def test_max_entries_evicts_oldest_first(self) -> None:
        clock = _ManualClock()
        with tempfile.TemporaryDirectory() as tmp:
            store = WebhookDedupeStore(Path(tmp) / "d.json", ttl_s=600, max_entries=2, clock=clock)
            self.assertFalse(store.check_and_record("e1"))
            clock.advance(1.0)
            self.assertFalse(store.check_and_record("e2"))
            clock.advance(1.0)
            self.assertFalse(store.check_and_record("e3"))
            self.assertEqual(store.summary()["entry_count"], 2)
            # e1 was evicted; e2 and e3 remain duplicates.
            self.assertTrue(store.check_and_record("e2"))
            self.assertTrue(store.check_and_record("e3"))
            self.assertFalse(store.check_and_record("e1"))

    def test_rejects_symlink_widened_perms_and_corrupt_json(self) -> None:
        if os.name == "posix":
            with tempfile.TemporaryDirectory() as tmp:
                real = Path(tmp) / "real.json"
                real.write_text("{}", encoding="utf-8")
                link = Path(tmp) / "link.json"
                link.symlink_to(real)
                with self.assertRaises(RelayError) as ctx:
                    WebhookDedupeStore(link)
                self.assertEqual(ctx.exception.status, 403)

                widened = Path(tmp) / "wide.json"
                widened.write_text(
                    json.dumps({"schema": DEDUPE_SCHEMA, "entries": {}}), encoding="utf-8"
                )
                os.chmod(widened, 0o644)
                with self.assertRaises(RelayError) as ctx2:
                    WebhookDedupeStore(widened)
                self.assertEqual(ctx2.exception.status, 403)

        with tempfile.TemporaryDirectory() as tmp:
            corrupt = Path(tmp) / "bad.json"
            corrupt.write_text('{"schema":"ldw-webhook-dedupe-v1","entries":{},"entries":{}}', encoding="utf-8")
            if os.name == "posix":
                os.chmod(corrupt, 0o600)
            with self.assertRaises(RelayError) as ctx3:
                WebhookDedupeStore(corrupt)
            self.assertEqual(ctx3.exception.status, 400)

    def test_concurrent_threads_record_exactly_one_non_duplicate(self) -> None:
        clock = _ManualClock()
        with tempfile.TemporaryDirectory() as tmp:
            store = WebhookDedupeStore(Path(tmp) / "race.json", ttl_s=600, max_entries=50, clock=clock)
            barrier = threading.Barrier(8)
            results: list[bool] = []
            lock = threading.Lock()

            def worker() -> None:
                barrier.wait()
                dup = store.check_and_record("shared-race-id")
                with lock:
                    results.append(dup)

            threads = [threading.Thread(target=worker) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(results.count(False), 1)
            self.assertEqual(results.count(True), 7)

    def test_validation_guards(self) -> None:
        store = WebhookDedupeStore(None, ttl_s=60, max_entries=5)
        with self.assertRaises(RelayError):
            store.check_and_record("   ")
        with self.assertRaises(RelayError):
            WebhookDedupeStore(None, ttl_s=0)
        with self.assertRaises(RelayError):
            WebhookDedupeStore(None, max_entries=0)
        for bad_ttl in (float("nan"), float("inf"), float("-inf"), True):
            with self.assertRaises(RelayError) as ctx_ttl:
                WebhookDedupeStore(None, ttl_s=bad_ttl)
            self.assertEqual(ctx_ttl.exception.code, "INVALID_WEBHOOK_DEDUPE_TTL")
        for bad_lock in (float("nan"), float("inf"), -1.0, True):
            with self.assertRaises(RelayError) as ctx_lock:
                WebhookDedupeStore(None, lock_timeout_s=bad_lock)
            self.assertEqual(ctx_lock.exception.code, "INVALID_LOCK_TIMEOUT")
        with tempfile.TemporaryDirectory() as tmp:
            bad_nan = Path(tmp) / "nan.json"
            digest = hash_event_id("evt-nan")
            bad_nan.write_text(
                f'{{"schema":"{DEDUPE_SCHEMA}","entries":{{"{digest}":NaN}}}}',
                encoding="utf-8",
            )
            if os.name == "posix":
                os.chmod(bad_nan, 0o600)
            with self.assertRaises(RelayError) as ctx_nan:
                WebhookDedupeStore(bad_nan)
            self.assertEqual(ctx_nan.exception.code, "WEBHOOK_DEDUPE_TIMESTAMP_INVALID")


    def test_save_rejects_non_finite_clock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dedupe.json"
            store = WebhookDedupeStore(path, clock=lambda: float("nan"))
            with self.assertRaises(ValueError):
                store.check_and_record("evt-nan-clock")


if __name__ == "__main__":
    unittest.main()
