"""Unit tests for offline Standard Webhooks v1 verifier (`webhook_verify.py`)."""
from __future__ import annotations

import base64
import unittest

from relay_common import RelayError
from webhook_verify import (
    parse_whsec_key,
    sign_standard_webhook,
    verify_standard_webhook,
)


class WebhookVerifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.raw_key = b"k" * 32
        self.secret = "whsec_" + base64.b64encode(self.raw_key).decode("ascii")
        self.body = b'{"room_id":"pilot-room","seq":7}'
        self.webhook_id = "msg_01TEST"
        self.ts = "1700000000"

    def test_parse_whsec_key_prefix_and_invalid(self) -> None:
        self.assertEqual(parse_whsec_key(self.secret), self.raw_key)
        raw_b64 = base64.b64encode(self.raw_key).decode("ascii")
        self.assertEqual(parse_whsec_key(raw_b64), self.raw_key)
        for bad in ("", "whsec_", "whsec_not-valid-base64!!!"):
            with self.assertRaises(RelayError) as ctx:
                parse_whsec_key(bad)
            self.assertEqual(ctx.exception.status, 400)

    def test_verify_valid_and_case_insensitive_headers(self) -> None:
        sig = sign_standard_webhook(
            webhook_id=self.webhook_id,
            webhook_timestamp=self.ts,
            raw_body=self.body,
            secret=self.secret,
        )
        res = verify_standard_webhook(
            headers={
                "Webhook-Id": self.webhook_id,
                "Webhook-Timestamp": self.ts,
                "Webhook-Signature": sig,
            },
            raw_body=self.body,
            secret=self.secret,
            now=1700000120,
        )
        self.assertTrue(res["verified"])
        self.assertEqual(res["webhook_id"], self.webhook_id)
        self.assertEqual(res["wake_authority"], "NONE")
        self.assertFalse(res["duplicate"])

    def test_verify_key_rotation_multiple_v1_candidates(self) -> None:
        old_secret = "whsec_" + base64.b64encode(b"o" * 32).decode("ascii")
        sig_old = sign_standard_webhook(
            webhook_id=self.webhook_id,
            webhook_timestamp=self.ts,
            raw_body=self.body,
            secret=old_secret,
        )
        sig_new = sign_standard_webhook(
            webhook_id=self.webhook_id,
            webhook_timestamp=self.ts,
            raw_body=self.body,
            secret=self.secret,
        )
        res = verify_standard_webhook(
            headers={
                "webhook-id": self.webhook_id,
                "webhook-timestamp": self.ts,
                "webhook-signature": f"v2,ignored {sig_old} {sig_new}",
            },
            raw_body=self.body,
            secret=self.secret,
            now=1700000005,
        )
        self.assertTrue(res["verified"])
        self.assertEqual(res["checked_candidates"], 2)

    def test_rejects_missing_headers_skew_tamper_and_unsupported_scheme(self) -> None:
        sig = sign_standard_webhook(
            webhook_id=self.webhook_id,
            webhook_timestamp=self.ts,
            raw_body=self.body,
            secret=self.secret,
        )
        # Missing headers
        with self.assertRaises(RelayError) as ctx:
            verify_standard_webhook(headers={}, raw_body=self.body, secret=self.secret, now=1700000000)
        self.assertEqual(ctx.exception.status, 401)
        # Timestamp skew (> 300s)
        with self.assertRaises(RelayError) as ctx:
            verify_standard_webhook(
                headers={"webhook-id": self.webhook_id, "webhook-timestamp": self.ts, "webhook-signature": sig},
                raw_body=self.body,
                secret=self.secret,
                now=1700000301,
            )
        self.assertEqual(ctx.exception.status, 401)
        # Tampered raw bytes (e.g. re-serialized whitespace)
        with self.assertRaises(RelayError) as ctx:
            verify_standard_webhook(
                headers={"webhook-id": self.webhook_id, "webhook-timestamp": self.ts, "webhook-signature": sig},
                raw_body=b'{"room_id": "pilot-room", "seq": 7}',
                secret=self.secret,
                now=1700000000,
            )
        self.assertEqual(ctx.exception.status, 401)
        # Unsupported scheme only
        with self.assertRaises(RelayError) as ctx:
            verify_standard_webhook(
                headers={"webhook-id": self.webhook_id, "webhook-timestamp": self.ts, "webhook-signature": "v2,abc"},
                raw_body=self.body,
                secret=self.secret,
                now=1700000000,
            )
        self.assertEqual(ctx.exception.status, 401)

    def test_dedupe_callback_hook(self) -> None:
        seen: set[str] = set()
        sig = sign_standard_webhook(
            webhook_id=self.webhook_id,
            webhook_timestamp=self.ts,
            raw_body=self.body,
            secret=self.secret,
        )
        def check(wid: str) -> bool:
            if wid in seen:
                return True
            seen.add(wid)
            return False

        hdrs = {"webhook-id": self.webhook_id, "webhook-timestamp": self.ts, "webhook-signature": sig}
        r1 = verify_standard_webhook(headers=hdrs, raw_body=self.body, secret=self.secret, now=1700000000, dedupe_check=check)
        r2 = verify_standard_webhook(headers=hdrs, raw_body=self.body, secret=self.secret, now=1700000000, dedupe_check=check)
        self.assertFalse(r1["duplicate"])
        self.assertTrue(r2["duplicate"])


if __name__ == "__main__":
    unittest.main()
