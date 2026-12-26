"""Unit tests for pure stdlib OAuth 2.1 / PKCE (S256) helpers in oauth_pkce."""
from __future__ import annotations

import threading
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

    def test_scope_validation_least_privilege_and_default_policy(self) -> None:
        self.assertEqual(oauth_pkce.validate_scopes(None), ("relay:read",))
        self.assertEqual(
            oauth_pkce.validate_scopes(None, allowed=["relay:read", "relay:send"]),
            ("relay:read",),
        )
        # Default scope MUST be rejected when not included in client allowed policy.
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            oauth_pkce.validate_scopes(None, allowed=["relay:signal"])
        self.assertEqual(ctx.exception.code, "invalid_scope")
        # Malformed allowed inputs rejected with typed OAuthError.
        for bad_allowed in ("relay:read", [], ["relay:unknown"], ["  "]):
            with self.subTest(allowed=bad_allowed):
                with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                    oauth_pkce.validate_scopes("relay:read", allowed=bad_allowed)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.code, "invalid_scope")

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
            "https://user:pass@lowcountrydigitalworks.com/crewstew/callback",
            "https://lowcountrydigitalworks.com/crewstew/callback\x00",
        ):
            with self.subTest(uri=bad):
                with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                    oauth_pkce.validate_redirect_uri(bad, registered)
                self.assertEqual(ctx.exception.code, "invalid_redirect_uri")

        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            oauth_pkce.validate_redirect_uri(registered[0], [])
        self.assertEqual(ctx.exception.code, "invalid_redirect_uri")
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            oauth_pkce.validate_redirect_uri(registered[0], registered[0])  # type: ignore[arg-type]
        self.assertEqual(ctx.exception.code, "invalid_redirect_uri")

    def test_sha256_token_digest_helpers(self) -> None:
        digest = oauth_pkce.hash_token_sha256("synthetic-token-value")
        self.assertEqual(len(digest), 64)
        self.assertTrue(oauth_pkce.verify_token_digest("synthetic-token-value", digest))
        self.assertFalse(oauth_pkce.verify_token_digest("other-token", digest))
        self.assertFalse(oauth_pkce.verify_token_digest("synthetic-token-value", "NOT_HEX"))

    def test_auth_code_exchange_policy_replay_expiry_and_tokenpair_repr(self) -> None:
        now = [1000.0]
        tracker = oauth_pkce.OAuthTokenFamilyTracker(clock=lambda: now[0])
        registered = ["http://127.0.0.1:8788/oauth/callback"]
        verifier = oauth_pkce.generate_code_verifier()
        challenge = oauth_pkce.derive_code_challenge(verifier)

        # Client-specific allowed_scopes enforced on both explicit and default scopes.
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.issue_authorization_code(
                client_id="signal-only-client",
                redirect_uri=registered[0],
                registered_redirect_uris=registered,
                code_challenge=challenge,
                scopes=None,
                allowed_scopes=["relay:signal"],
            )
        self.assertEqual(ctx.exception.code, "invalid_scope")
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.issue_authorization_code(
                client_id="signal-only-client",
                redirect_uri=registered[0],
                registered_redirect_uris=registered,
                code_challenge=challenge,
                scopes=["relay:send"],
                allowed_scopes=["relay:signal"],
            )
        self.assertEqual(ctx.exception.code, "invalid_scope")

        code = tracker.issue_authorization_code(
            client_id="crewstew-panel",
            redirect_uri=registered[0],
            registered_redirect_uris=registered,
            code_challenge=challenge,
            scopes=["relay:read", "relay:signal"],
            allowed_scopes=["relay:read", "relay:signal"],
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
        # Plaintext tokens MUST NOT appear in TokenPair repr().
        pair_repr = repr(pair)
        self.assertNotIn(pair.access_token, pair_repr)
        self.assertNotIn(pair.refresh_token, pair_repr)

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

    def test_refresh_rotation_client_binding_before_reuse_and_purge(self) -> None:
        now = [2000.0]
        tracker = oauth_pkce.OAuthTokenFamilyTracker(
            clock=lambda: now[0], access_ttl_s=60.0, refresh_ttl_s=300.0
        )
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

        # Wrong client presenting rotated refresh token MUST fail with invalid_grant
        # and MUST NOT trigger family revocation side effects.
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.rotate_refresh_token(
                refresh_token=pair1.refresh_token,
                client_id="wrong-client",
            )
        self.assertEqual(ctx.exception.code, "invalid_grant")
        pre_status = tracker.family_status(pair1.family_id)
        self.assertFalse(pre_status["revoked"])
        self.assertFalse(pre_status["reuse_detected"])

        # Matching client presenting already-rotated refresh token triggers reuse detection.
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

        # Purge expired removes used code + expired family cleanly.
        now[0] += 301.0
        purged = tracker.purge_expired()
        self.assertEqual(purged["purged_codes"], 1)
        self.assertEqual(purged["purged_families"], 1)
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.family_status(pair1.family_id)
        self.assertEqual(ctx.exception.code, "invalid_grant")

    def test_concurrent_code_exchange_allows_single_use(self) -> None:
        tracker = oauth_pkce.OAuthTokenFamilyTracker(clock=lambda: 5000.0)
        registered = ["http://127.0.0.1:8788/oauth/callback"]
        verifier = oauth_pkce.generate_code_verifier()
        challenge = oauth_pkce.derive_code_challenge(verifier)
        code = tracker.issue_authorization_code(
            client_id="crewstew-panel",
            redirect_uri=registered[0],
            registered_redirect_uris=registered,
            code_challenge=challenge,
        )
        barrier = threading.Barrier(4)
        outcomes: list[str] = []
        out_lock = threading.Lock()

        def worker() -> None:
            barrier.wait()
            try:
                tracker.exchange_authorization_code(
                    code=code,
                    client_id="crewstew-panel",
                    redirect_uri=registered[0],
                    code_verifier=verifier,
                )
                result = "ok"
            except oauth_pkce.OAuthError:
                result = "err"
            with out_lock:
                outcomes.append(result)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(outcomes.count("ok"), 1)
        self.assertEqual(outcomes.count("err"), 3)


if __name__ == "__main__":
    unittest.main()
