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

    def test_refresh_rotation_clears_superseded_access_index_and_revokes_on_reuse(self) -> None:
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
        # Superseded access digest MUST be removed from index immediately (size stays 1).
        self.assertEqual(tracker.index_stats()["access_index_size"], 1)
        pair3 = tracker.rotate_refresh_token(
            refresh_token=pair2.refresh_token,
            client_id="crewstew-panel",
        )
        self.assertEqual(tracker.index_stats()["access_index_size"], 1)
        self.assertEqual(tracker.index_stats()["refresh_index_size"], 3)

        # Old access tokens are removed/rejected.
        for old_access in (pair1.access_token, pair2.access_token):
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                tracker.verify_access_token(old_access)
            self.assertEqual(ctx.exception.code, "invalid_token")
        # Latest access token works.
        tracker.verify_access_token(pair3.access_token)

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
        self.assertEqual(tracker.index_stats()["access_index_size"], 1)

        # Matching client presenting already-rotated refresh token triggers reuse detection.
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.rotate_refresh_token(
                refresh_token=pair1.refresh_token,
                client_id="crewstew-panel",
            )
        self.assertEqual(ctx.exception.code, "refresh_token_reused")
        # Active access index MUST be cleared immediately on reuse revocation.
        self.assertEqual(tracker.index_stats()["access_index_size"], 0)

        # Entire family is now revoked (even pair3 fails).
        with self.assertRaises(oauth_pkce.OAuthError):
            tracker.verify_access_token(pair3.access_token)
        with self.assertRaises(oauth_pkce.OAuthError):
            tracker.rotate_refresh_token(
                refresh_token=pair3.refresh_token,
                client_id="crewstew-panel",
            )

        status = tracker.family_status(pair1.family_id)
        self.assertTrue(status["revoked"])
        self.assertTrue(status["reuse_detected"])
        self.assertEqual(status["rotated_count"], 2)
        rendered = repr(status)
        for secret in (
            pair1.access_token,
            pair1.refresh_token,
            pair2.access_token,
            pair2.refresh_token,
            pair3.access_token,
            pair3.refresh_token,
        ):
            self.assertNotIn(secret, rendered)

        # Past refresh_ttl_s but BEFORE absolute_expires_at: used code is purged,
        # while revoked family & replay markers MUST remain retained through absolute_expires_at.
        now[0] += 301.0
        purged_mid = tracker.purge_expired()
        self.assertEqual(purged_mid["purged_codes"], 1)
        self.assertEqual(purged_mid["purged_families"], 0)
        self.assertEqual(tracker.index_stats()["refresh_index_size"], 3)
        self.assertTrue(tracker.family_status(pair1.family_id)["revoked"])

        # Past absolute_expires_at: expired family & replay markers are purged cleanly.
        now[0] = 2000.0 + oauth_pkce.DEFAULT_MAX_FAMILY_LIFETIME_S
        purged = tracker.purge_expired()
        self.assertEqual(purged["purged_codes"], 0)
        self.assertEqual(purged["purged_families"], 1)
        self.assertEqual(tracker.index_stats()["refresh_index_size"], 0)
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.family_status(pair1.family_id)
        self.assertEqual(ctx.exception.code, "invalid_grant")

    def test_explicit_revoke_family_clears_access_index_immediately(self) -> None:
        now = [3000.0]
        tracker = oauth_pkce.OAuthTokenFamilyTracker(clock=lambda: now[0])
        registered = ["http://127.0.0.1:8788/oauth/callback"]
        verifier = oauth_pkce.generate_code_verifier()
        challenge = oauth_pkce.derive_code_challenge(verifier)
        code = tracker.issue_authorization_code(
            client_id="crewstew-panel",
            redirect_uri=registered[0],
            registered_redirect_uris=registered,
            code_challenge=challenge,
        )
        pair = tracker.exchange_authorization_code(
            code=code,
            client_id="crewstew-panel",
            redirect_uri=registered[0],
            code_verifier=verifier,
        )
        self.assertEqual(tracker.index_stats()["access_index_size"], 1)
        self.assertTrue(tracker.revoke_family(pair.family_id))
        self.assertEqual(tracker.index_stats()["access_index_size"], 0)
        self.assertFalse(tracker.revoke_family("fam_missing"))
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.verify_access_token(pair.access_token)
        self.assertEqual(ctx.exception.code, "invalid_token")

    def test_absolute_family_lifetime_and_bounded_rotation_history(self) -> None:
        now = [4000.0]
        tracker = oauth_pkce.OAuthTokenFamilyTracker(
            clock=lambda: now[0],
            access_ttl_s=60.0,
            refresh_ttl_s=120.0,
            max_family_lifetime_s=200.0,
            max_rotations_per_family=2,
        )
        registered = ["http://127.0.0.1:8788/oauth/callback"]
        verifier = oauth_pkce.generate_code_verifier()
        challenge = oauth_pkce.derive_code_challenge(verifier)
        code = tracker.issue_authorization_code(
            client_id="crewstew-panel",
            redirect_uri=registered[0],
            registered_redirect_uris=registered,
            code_challenge=challenge,
        )
        pair1 = tracker.exchange_authorization_code(
            code=code,
            client_id="crewstew-panel",
            redirect_uri=registered[0],
            code_verifier=verifier,
        )
        self.assertEqual(tracker.family_status(pair1.family_id)["absolute_expires_at"], 4200.0)

        now[0] = 4090.0
        pair2 = tracker.rotate_refresh_token(refresh_token=pair1.refresh_token, client_id="crewstew-panel")
        now[0] = 4170.0
        pair3 = tracker.rotate_refresh_token(refresh_token=pair2.refresh_token, client_id="crewstew-panel")
        # Access token expires_in MUST be capped by absolute_expires_at (4200 - 4170 = 30s).
        self.assertEqual(pair3.expires_in, 30)
        # Rotation limit reached: third rotation fails closed WITHOUT dropping replay markers.
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.rotate_refresh_token(refresh_token=pair3.refresh_token, client_id="crewstew-panel")
        self.assertEqual(ctx.exception.code, "invalid_grant")
        self.assertEqual(tracker.family_status(pair1.family_id)["rotated_count"], 2)

        # Past absolute_expires_at, even within refresh_ttl_s window, family expires and fails closed.
        now[0] = 4200.0
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.verify_access_token(pair3.access_token)
        self.assertEqual(ctx.exception.code, "invalid_token")
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.rotate_refresh_token(refresh_token=pair3.refresh_token, client_id="crewstew-panel")
        self.assertEqual(ctx.exception.code, "invalid_grant")
        self.assertEqual(tracker.index_stats()["access_index_size"], 0)
        purged = tracker.purge_expired()
        self.assertEqual(purged["purged_families"], 1)

    def test_capacity_bounds_purge_first_then_fail_closed(self) -> None:
        now = [6000.0]
        tracker = oauth_pkce.OAuthTokenFamilyTracker(
            clock=lambda: now[0],
            access_ttl_s=30.0,
            refresh_ttl_s=100.0,
            max_family_lifetime_s=150.0,
            max_active_codes=1,
            max_active_families=1,
        )
        registered = ["http://127.0.0.1:8788/oauth/callback"]
        verifier = oauth_pkce.generate_code_verifier()
        challenge = oauth_pkce.derive_code_challenge(verifier)

        code1 = tracker.issue_authorization_code(
            client_id="crewstew-panel",
            redirect_uri=registered[0],
            registered_redirect_uris=registered,
            code_challenge=challenge,
            ttl_s=20.0,
        )
        # Second live code rejected fail-closed while code1 is active.
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.issue_authorization_code(
                client_id="crewstew-panel",
                redirect_uri=registered[0],
                registered_redirect_uris=registered,
                code_challenge=challenge,
                ttl_s=20.0,
            )
        self.assertEqual(ctx.exception.code, "server_error")

        pair1 = tracker.exchange_authorization_code(
            code=code1,
            client_id="crewstew-panel",
            redirect_uri=registered[0],
            code_verifier=verifier,
        )
        # Issuing code2 succeeds because used code1 is purged first.
        code2 = tracker.issue_authorization_code(
            client_id="crewstew-panel",
            redirect_uri=registered[0],
            registered_redirect_uris=registered,
            code_challenge=challenge,
            ttl_s=200.0,
        )
        # Exchanging code2 fails closed while family1 is active (never evicts family1).
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.exchange_authorization_code(
                code=code2,
                client_id="crewstew-panel",
                redirect_uri=registered[0],
                code_verifier=verifier,
            )
        self.assertEqual(ctx.exception.code, "server_error")
        # Family1 remains valid and unaffected.
        tracker.verify_access_token(pair1.access_token)

        # Past refresh_ttl_s (100s) but BEFORE absolute_expires_at (150s),
        # family1 MUST remain retained so replay/revocation history is not dropped early.
        now[0] = 6101.0
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.exchange_authorization_code(
                code=code2,
                client_id="crewstew-panel",
                redirect_uri=registered[0],
                code_verifier=verifier,
            )
        self.assertEqual(ctx.exception.code, "server_error")

        # Once family1 reaches absolute_expires_at (6150.0), exchanging code2 purges it and succeeds.
        now[0] = 6150.0
        pair2 = tracker.exchange_authorization_code(
            code=code2,
            client_id="crewstew-panel",
            redirect_uri=registered[0],
            code_verifier=verifier,
        )
        self.assertNotEqual(pair1.family_id, pair2.family_id)
        self.assertEqual(tracker.index_stats()["active_families"], 1)
        self.assertEqual(tracker.index_stats()["access_index_size"], 1)

    def test_constructor_rejects_invalid_bounds(self) -> None:
        for kwargs in (
            {"max_family_lifetime_s": 0},
            {"max_family_lifetime_s": True},
            {"max_family_lifetime_s": float("nan")},
            {"max_rotations_per_family": 0},
            {"max_rotations_per_family": True},
            {"max_active_codes": -1},
            {"max_active_families": 1.5},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                    oauth_pkce.OAuthTokenFamilyTracker(**kwargs)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.code, "invalid_request")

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


    def test_purge_preserves_access_validity_when_access_ttl_exceeds_refresh_ttl(self) -> None:
        """purge_expired() must never change access-token validity at the same clock."""
        registered = ["http://127.0.0.1:8788/oauth/callback"]
        verifier = oauth_pkce.generate_code_verifier()
        challenge = oauth_pkce.derive_code_challenge(verifier)

        def verdict(tracker: oauth_pkce.OAuthTokenFamilyTracker, token: str) -> str:
            try:
                tracker.verify_access_token(token)
                return "valid"
            except oauth_pkce.OAuthError as exc:
                return exc.code

        for offset_s, expected in (
            (29.0, "valid"),
            (30.0, "valid"),
            (60.0, "valid"),
            (89.0, "valid"),
            (90.0, "invalid_token"),
            (119.0, "invalid_token"),
            (120.0, "invalid_token"),
        ):
            with self.subTest(offset_s=offset_s):
                now = [7000.0]
                tracker = oauth_pkce.OAuthTokenFamilyTracker(
                    clock=lambda: now[0],
                    access_ttl_s=90.0,
                    refresh_ttl_s=30.0,
                    max_family_lifetime_s=120.0,
                )
                code = tracker.issue_authorization_code(
                    client_id="crewstew-panel",
                    redirect_uri=registered[0],
                    registered_redirect_uris=registered,
                    code_challenge=challenge,
                )
                pair = tracker.exchange_authorization_code(
                    code=code,
                    client_id="crewstew-panel",
                    redirect_uri=registered[0],
                    code_verifier=verifier,
                )
                now[0] = 7000.0 + offset_s
                before = verdict(tracker, pair.access_token)
                tracker.purge_expired()
                after = verdict(tracker, pair.access_token)
                self.assertEqual(before, expected)
                self.assertEqual(after, before)

    def test_replay_history_retained_through_absolute_family_expiry(self) -> None:
        """Rotated refresh replay markers and revocation persist until absolute_expires_at."""
        now = [8000.0]
        tracker = oauth_pkce.OAuthTokenFamilyTracker(
            clock=lambda: now[0],
            access_ttl_s=90.0,
            refresh_ttl_s=30.0,
            max_family_lifetime_s=120.0,
        )
        registered = ["http://127.0.0.1:8788/oauth/callback"]
        verifier = oauth_pkce.generate_code_verifier()
        challenge = oauth_pkce.derive_code_challenge(verifier)
        code = tracker.issue_authorization_code(
            client_id="crewstew-panel",
            redirect_uri=registered[0],
            registered_redirect_uris=registered,
            code_challenge=challenge,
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
        # Advance past refresh_expires_at (8030) and access_expires_at (8090),
        # still strictly before absolute_expires_at (8120).
        for check_ts in (8035.0, 8095.0, 8119.0):
            now[0] = check_ts
            purged = tracker.purge_expired()
            self.assertEqual(purged["purged_families"], 0)
            self.assertEqual(tracker.index_stats()["active_families"], 1)
            self.assertEqual(tracker.index_stats()["refresh_index_size"], 2)

        # Even at t=8119 (past both refresh idle and access TTL), replaying pair1's
        # rotated refresh token MUST still be detected and revoke the family.
        with self.assertRaises(oauth_pkce.OAuthError) as ctx:
            tracker.rotate_refresh_token(
                refresh_token=pair1.refresh_token,
                client_id="crewstew-panel",
            )
        self.assertEqual(ctx.exception.code, "refresh_token_reused")
        status = tracker.family_status(pair2.family_id)
        self.assertTrue(status["revoked"])
        self.assertTrue(status["reuse_detected"])

        # Once absolute_expires_at (8120) is reached, purge_expired() removes the family
        # and all replay markers cleanly.
        now[0] = 8120.0
        purged_final = tracker.purge_expired()
        self.assertEqual(purged_final["purged_families"], 1)
        self.assertEqual(tracker.index_stats()["active_families"], 0)
        self.assertEqual(tracker.index_stats()["refresh_index_size"], 0)
        self.assertEqual(tracker.index_stats()["access_index_size"], 0)

if __name__ == "__main__":
    unittest.main()
