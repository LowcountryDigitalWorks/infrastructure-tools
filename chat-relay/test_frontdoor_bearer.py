"""Unit tests for v0 front-door per-role bearer adapter contract."""
from __future__ import annotations

import json
import unittest

from frontdoor_bearer import (
    MAX_BODY_BYTES,
    MAX_JSON_BYTES,
    STATUS_NOTICE,
    BearerRoleBinding,
    FrontDoorBearerAdapter,
    digest_bearer_token,
)
from relay import RelayError

# Strictly synthetic placeholder values — never real credentials.
_MUSE_TOKEN = "synthetic-placeholder-muse-0001"
_CODEX_TOKEN = "synthetic-placeholder-codex-0002"
_MSG_UUID = "22222222-2222-4222-8222-222222222222"


def _make_adapter(*, now: float = 1000.0, muse_expires: float | None = 2000.0, muse_active: bool = True) -> FrontDoorBearerAdapter:
    return FrontDoorBearerAdapter(
        [
            BearerRoleBinding(
                role="muse",
                principal_id="muse",
                token_sha256=digest_bearer_token(_MUSE_TOKEN),
                allowed_rooms=frozenset({"ops-relay", "pilot-room"}),
                allowed_actions=frozenset({"post_message", "read_room", "poll_mailbox"}),
                expires_at=muse_expires,
                active=muse_active,
            ),
            BearerRoleBinding(
                role="codex",
                principal_id="codex",
                token_sha256=digest_bearer_token(_CODEX_TOKEN),
                allowed_rooms=frozenset({"dev-room"}),
                allowed_actions=frozenset({"read_room"}),
                expires_at=None,
                active=True,
            ),
        ],
        clock=lambda: now,
    )


class FrontDoorBearerTests(unittest.TestCase):
    def test_valid_post_message_maps_to_stage2_envelope_without_wake(self) -> None:
        adapter = _make_adapter()
        payload = json.dumps({
            "action": "post_message",
            "room_id": "ops-relay",
            "message_id": _MSG_UUID,
            "body": "synthetic status check",
        }).encode("utf-8")
        env = adapter.verify_and_authorize(
            claimed_role="muse",
            authorization_header=f"Bearer {_MUSE_TOKEN}",
            raw_json_bytes=payload,
        )
        self.assertEqual(env["principal_id"], "muse")
        self.assertEqual(env["adapter_mode"], "poll_only")
        self.assertEqual(env["wake_authority"], "NONE")
        self.assertTrue(env["capture_before_ack"])
        self.assertEqual(env["delivery_status"], STATUS_NOTICE)
        self.assertEqual(env["stage2_payload"]["sender"], "muse")
        self.assertNotIn(_MUSE_TOKEN, json.dumps(env))

    def test_missing_or_wrong_scheme_or_cross_role_token_returns_401(self) -> None:
        adapter = _make_adapter()
        body = json.dumps({"action": "read_room", "room_id": "ops-relay"}).encode("utf-8")

        with self.assertRaises(RelayError) as ctx:
            adapter.verify_and_authorize(claimed_role="muse", authorization_header=None, raw_json_bytes=body)
        self.assertEqual(ctx.exception.status, 401)

        with self.assertRaises(RelayError) as ctx:
            adapter.verify_and_authorize(claimed_role="muse", authorization_header=f"Basic {_MUSE_TOKEN}", raw_json_bytes=body)
        self.assertEqual(ctx.exception.status, 401)

        # Cross-role token rejected with 401
        with self.assertRaises(RelayError) as ctx:
            adapter.verify_and_authorize(claimed_role="muse", authorization_header=f"Bearer {_CODEX_TOKEN}", raw_json_bytes=body)
        self.assertEqual(ctx.exception.status, 401)

        # Unknown role rejected with 401
        with self.assertRaises(RelayError) as ctx:
            adapter.verify_and_authorize(claimed_role="ghost", authorization_header=f"Bearer {_MUSE_TOKEN}", raw_json_bytes=body)
        self.assertEqual(ctx.exception.status, 401)

    def test_expired_and_revoked_tokens_rejected(self) -> None:
        expired = _make_adapter(now=2500.0, muse_expires=2000.0)
        body = json.dumps({"action": "read_room", "room_id": "ops-relay"}).encode("utf-8")
        with self.assertRaises(RelayError) as ctx:
            expired.verify_and_authorize(claimed_role="muse", authorization_header=f"Bearer {_MUSE_TOKEN}", raw_json_bytes=body)
        self.assertEqual(ctx.exception.status, 401)
        self.assertEqual(ctx.exception.code, "TOKEN_EXPIRED")

        revoked = _make_adapter(muse_active=False)
        with self.assertRaises(RelayError) as ctx:
            revoked.verify_and_authorize(claimed_role="muse", authorization_header=f"Bearer {_MUSE_TOKEN}", raw_json_bytes=body)
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.code, "TOKEN_REVOKED")

    def test_room_and_action_allowlists_enforced_403(self) -> None:
        adapter = _make_adapter()
        # codex cannot access ops-relay
        bad_room = json.dumps({"action": "read_room", "room_id": "ops-relay"}).encode("utf-8")
        with self.assertRaises(RelayError) as ctx:
            adapter.verify_and_authorize(claimed_role="codex", authorization_header=f"Bearer {_CODEX_TOKEN}", raw_json_bytes=bad_room)
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.code, "ROOM_NOT_ALLOWED")

        # codex cannot post_message
        bad_action = json.dumps({
            "action": "post_message",
            "room_id": "dev-room",
            "message_id": _MSG_UUID,
            "body": "hi",
        }).encode("utf-8")
        with self.assertRaises(RelayError) as ctx:
            adapter.verify_and_authorize(claimed_role="codex", authorization_header=f"Bearer {_CODEX_TOKEN}", raw_json_bytes=bad_action)
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.code, "ACTION_NOT_ALLOWED")

    def test_size_ceilings_and_unknown_fields_and_manifest_redaction(self) -> None:
        adapter = _make_adapter()

        # Unknown field -> 400
        unknown = json.dumps({"action": "read_room", "room_id": "ops-relay", "wake_now": True}).encode("utf-8")
        with self.assertRaises(RelayError) as ctx:
            adapter.verify_and_authorize(claimed_role="muse", authorization_header=f"Bearer {_MUSE_TOKEN}", raw_json_bytes=unknown)
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(ctx.exception.code, "UNKNOWN_FIELD")

        # Body > 8 KiB -> 413
        big_body = json.dumps({
            "action": "post_message",
            "room_id": "ops-relay",
            "message_id": _MSG_UUID,
            "body": "x" * (MAX_BODY_BYTES + 1),
        }).encode("utf-8")
        with self.assertRaises(RelayError) as ctx:
            adapter.verify_and_authorize(claimed_role="muse", authorization_header=f"Bearer {_MUSE_TOKEN}", raw_json_bytes=big_body)
        self.assertEqual(ctx.exception.status, 413)
        self.assertEqual(ctx.exception.code, "BODY_TOO_LARGE")

        # JSON > 16 KiB -> 413
        huge_json = b" " * (MAX_JSON_BYTES + 1)
        with self.assertRaises(RelayError) as ctx:
            adapter.verify_and_authorize(claimed_role="muse", authorization_header=f"Bearer {_MUSE_TOKEN}", raw_json_bytes=huge_json)
        self.assertEqual(ctx.exception.status, 413)
        self.assertEqual(ctx.exception.code, "JSON_TOO_LARGE")

        # Public manifest contains neither raw tokens nor SHA-256 digests
        manifest_text = json.dumps(adapter.public_manifest())
        self.assertNotIn(_MUSE_TOKEN, manifest_text)
        self.assertNotIn(digest_bearer_token(_MUSE_TOKEN), manifest_text)


    def test_rejects_nonfinite_expiry_clock_and_json_constants(self):
        import math
        for bad_exp in (math.nan, math.inf, -math.inf):
            with self.assertRaises(RelayError) as ctx:
                BearerRoleBinding(
                    role="muse",
                    principal_id="muse",
                    token_sha256=digest_bearer_token(_MUSE_TOKEN),
                    allowed_rooms=frozenset({"general"}),
                    expires_at=bad_exp,
                )
            self.assertEqual(ctx.exception.code, "INVALID_EXPIRY")

        binding = BearerRoleBinding(
            role="muse",
            principal_id="muse",
            token_sha256=digest_bearer_token(_MUSE_TOKEN),
            allowed_rooms=frozenset({"general"}),
            expires_at=9999999999.0,
        )
        bad_clock_adapter = FrontDoorBearerAdapter([binding], clock=lambda: math.nan)
        with self.assertRaises(RelayError) as ctx:
            bad_clock_adapter.verify_and_authorize(
                claimed_role="muse",
                authorization_header=f"Bearer {_MUSE_TOKEN}",
                raw_json_bytes=b'{"action":"poll_mailbox","room_id":"general"}',
            )
        self.assertEqual(ctx.exception.code, "INVALID_CLOCK_TIME")

        good_adapter = FrontDoorBearerAdapter([binding], clock=lambda: 1000.0)
        with self.assertRaises(RelayError) as ctx:
            good_adapter.verify_and_authorize(
                claimed_role="muse",
                authorization_header=f"Bearer {_MUSE_TOKEN}",
                raw_json_bytes=b'{"action":"poll_mailbox","room_id":"general","limit":NaN}',
            )
        self.assertEqual(ctx.exception.code, "INVALID_JSON")

if __name__ == "__main__":
    unittest.main()
