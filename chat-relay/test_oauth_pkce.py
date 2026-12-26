"""Unit tests for pure stdlib OAuth 2.1 / PKCE (S256) helpers in oauth_pkce."""
from __future__ import annotations

import unittest

import oauth_pkce


class TestOAuthPkce(unittest.TestCase):
    def test_pkce_s256_roundtrip_and_plain_rejected(self) -> None:
        verifier = oauth_pkce.generate_code_verifier()
        self.assertGreaterEqual(len(verifier), 43)
        self.assertLessEqual(len(verifier), 128)
        challenge = oauth_pkce.derive_code_challenge(verifier, method="S256")
        self.assertEqual(len(challenge), 43)
        self.assertTrue(oauth_pkce.verify_code_challenge(verifier, challenge, method="S256"))
        self.assertFalse(oauth_pkce.verify_code_challenge(verifier, challenge, method="plain"))
        self.assertFalse(oauth_pkce.verify_code_challenge("wrong" * 10, challenge, method="S256"))
        self.assertFalse(oauth_pkce.verify_code_challenge("short", challenge, method="S256"))
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            oauth_pkce.derive_code_challenge(verifier, method="plain")
        self.assertEqual(ctx.exception.code, "invalid_request")

    def test_scope_validation_least_privilege(self) -> None:
        self.assertEqual(oauth_pkce.validate_scopes(None), ("relay:read",))
        self.assertEqual(
            oauth_pkce.validate_scopes("relay:signal relay:read relay:read"),
            ("relay:read", "relay:signal"),
        )
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            oauth_pkce.validate_scopes(["relay:read", "relay:admin"])
        self.assertEqual(ctx.exception.code, "invalid_scope")
        self.assertEqual(
            oauth_pkce.validate_scopes(["relay:read", "relay:admin"], allow_admin=True),
            ("relay:admin", "relay:read"),
        )
        with self.assertRaises(oauth_pkce.OAuthError):
            oauth_pkce.validate_scopes(["relay:superuser"])
        with self.assertRaises(oauth_pkce.OAuthError):
            oauth_pkce.validate_scopes([])

    def test_redirect_uri_exact_match_and_prohibitions(self) -> None:
        registered = [
            "https://lowcountrydigitalworks.com/crewstew/callback",
            "http://127.0.0.1:8788/oauth/callback",
        ]
        self.assertEqual(
            oauth_pkce.validate_redirect_uri(registered[0], registered),
            registered[0],
        )
        self.assertEqual(
            oauth_pkce.validate_redirect_uri(registered[1], registered),
            registered[1],
        )
        for bad in (
            "https://lowcountrydigitalworks.com/crewstew/*",
            "https://lowcountrydigitalworks.com/crewstew/callback#frag",
            "http://example.com/callback",
            "https://lowcountrydigitalworks.com/crewstew/callback?extra=1",
        ):
            with self.subTest(uri=bad):
                with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                    oauth_pkce.validate_redirect_uri(bad, registered)
                self.assertEqual(ctx.exception.code, "invalid_redirect_uri")

    def test_sha256_token_digest_helpers(self) -> None:
        digest = oauth_pkce.hash_token_sha256("synthetic-token-value")
        self.assertEqual(len(digest), 64)
        self.assertTrue(oauth_pkce.verify_token_digest("synthetic-token-value", digest))
        self.assertFalse(oauth_pkce.verify_token_digest("other-token", digest))
        self.assertFalse(oauth_pkce.verify_token_digest("synthetic-token-value", "NOT_HEX"))

    def test_auth_code_exchange_replay_and_expiry(self) -> None:
        now = [1000.0]
        tracker = oauth_pkce.OAuthTokenFamilyTracker(clock=lambda: now[0])
        registered = ["http://127.0.0.1:8788/oauth/callback"]
        verifier = oauth_pkce.generate_code_verifier()
        challenge = oauth_pkce.derive_code_challenge(verifier)

        code = tracker.issue_authorization_code(
            client_id="crewstew-panel",
            redirect_uri=registered[0],
            registered_redirect_uris=registered,
            code_challenge=challenge,
            scopes=["relay:read", "relay:signal"],
            ttl_s=60.0,
        )
        pair = tracker.exchange_authorization_code(
            code=code,
            client_id="crewstew-panel",
            redirect_uri=registered[0],
            code_verifier=verifier,
        )
        self.assertEqual(pair.token_type, "Bearer")
        self.assertEqual(pair.scopes, ("relay:read", "relay:signal"))

        verified = tracker.verify_access_token(
            pair.access_token, required_scopes=["relay:read"]
        )
        self.assertEqual(verified["family_id"], pair.family_id)
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.verify_access_token(pair.access_token, required_scopes=["relay:send"])
        self.assertEqual(ctx.exception.code, "insufficient_scope")

        # Replay of used code fails.
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.exchange_authorization_code(
                code=code,
                client_id="crewstew-panel",
                redirect_uri=registered[0],
                code_verifier=verifier,
            )
        self.assertEqual(ctx.exception.code, "invalid_grant")

        # Expired code fails.
        exp_code = tracker.issue_authorization_code(
            client_id="crewstew-panel",
            redirect_uri=registered[0],
            registered_redirect_uris=registered,
            code_challenge=challenge,
            ttl_s=30.0,
        )
        now[0] += 31.0
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.exchange_authorization_code(
                code=exp_code,
                client_id="crewstew-panel",
                redirect_uri=registered[0],
                code_verifier=verifier,
            )
        self.assertEqual(ctx.exception.code, "invalid_grant")

    def test_refresh_rotation_and_reuse_detection_revokes_family(self) -> None:
        now = [2000.0]
        tracker = oauth_pkce.OAuthTokenFamilyTracker(clock=lambda: now[0])
        registered = ["http://127.0.0.1:8788/oauth/callback"]
        verifier = oauth_pkce.generate_code_verifier()
        challenge = oauth_pkce.derive_code_challenge(verifier)

        code = tracker.issue_authorization_code(
            client_id="crewstew-panel",
            redirect_uri=registered[0],
            registered_redirect_uris=registered,
            code_challenge=challenge,
            scopes=["relay:read"],
        )
        pair1 = tracker.exchange_authorization_code(
            code=code,
            client_id="crewstew-panel",
            redirect_uri=registered[0],
            code_verifier=verifier,
        )
        pair2 = tracker.rotate_refresh_token(
            refresh_token=pair1.refresh_token,
            client_id="crewstew-panel",
        )
        self.assertNotEqual(pair1.access_token, pair2.access_token)
        self.assertNotEqual(pair1.refresh_token, pair2.refresh_token)
        # Old access token is superseded.
        with self.assertRaises(oauth_pkce.OAuthError):
            tracker.verify_access_token(pair1.access_token)
        # New access token works.
        tracker.verify_access_token(pair2.access_token)

        # Presenting already-rotated refresh token triggers reuse detection.
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.rotate_refresh_token(
                refresh_token=pair1.refresh_token,
                client_id="crewstew-panel",
            )
        self.assertEqual(ctx.exception.code, "refresh_token_reused")

        # Entire family is now revoked (even pair2 fails).
        with self.assertRaises(oauth_pkce.OAuthError):
            tracker.verify_access_token(pair2.access_token)
        with self.assertRaises(oauth_pkce.OAuthError):
            tracker.rotate_refresh_token(
                refresh_token=pair2.refresh_token,
                client_id="crewstew-panel",
            )

        status = tracker.family_status(pair1.family_id)
        self.assertTrue(status["revoked"])
        self.assertTrue(status["reuse_detected"])
        self.assertEqual(status["rotated_count"], 1)
        rendered = repr(status)
        self.assertNotIn(pair1.access_token, rendered)
        self.assertNotIn(pair1.refresh_token, rendered)
        self.assertNotIn(pair2.access_token, rendered)
        self.assertNotIn(pair2.refresh_token, rendered)


if __name__ == "__main__":
    unittest.main()
