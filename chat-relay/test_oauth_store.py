"""Unit and restart-persistence tests for durable atomic OAuth 2.1 store."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import oauth_pkce
from oauth_store import (
    ClientPolicy,
    DurableOAuthStore,
    OAUTH_STORE_SCHEMA,
)


class TestDurableOAuthStore(unittest.TestCase):
    def test_client_policy_registry_persistence_and_server_derived_enforcement(self) -> None:
        now = [1_798_300_000.0]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oauth_store.json"
            store = DurableOAuthStore(path, clock=lambda: now[0])
            pol = store.register_client(
                client_id="crewstew-panel",
                redirect_uris=["https://lowcountrydigitalworks.com/crewstew/callback"],
                allowed_scopes=["relay:signal", "relay:send"],
                allow_admin=False,
            )
            self.assertIsInstance(pol, ClientPolicy)
            self.assertEqual(pol.allowed_scopes, ("relay:send", "relay:signal"))
            self.assertEqual(pol.policy_version, 1)

            # Duplicate registration refused unless replace=True.
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                store.register_client(
                    client_id="crewstew-panel",
                    redirect_uris=["https://lowcountrydigitalworks.com/crewstew/callback"],
                    allowed_scopes=["relay:read"],
                )
            self.assertEqual(ctx.exception.code, "invalid_client")

            # relay:admin without allow_admin=True refused.
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                store.register_client(
                    client_id="bad-admin",
                    redirect_uris=["https://lowcountrydigitalworks.com/crewstew/callback"],
                    allowed_scopes=["relay:read", "relay:admin"],
                    allow_admin=False,
                )
            self.assertEqual(ctx.exception.code, "invalid_scope")

            # Verify 0600 permissions on POSIX.
            if os.name == "posix":
                mode = stat.S_IMODE(os.lstat(path).st_mode)
                self.assertEqual(mode, 0o600)

            # Simulated process restart: policy survives identically.
            reloaded = DurableOAuthStore(path, clock=lambda: now[0])
            self.assertEqual(reloaded.list_client_ids(), ("crewstew-panel",))
            got = reloaded.get_client_policy("crewstew-panel")
            self.assertEqual(got, pol)

            verifier = oauth_pkce.generate_code_verifier()
            challenge = oauth_pkce.derive_code_challenge(verifier)

            # Default scope (relay:read) is disallowed by persisted policy -> rejected.
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                reloaded.issue_authorization_code(
                    client_id="crewstew-panel",
                    redirect_uri="https://lowcountrydigitalworks.com/crewstew/callback",
                    code_challenge=challenge,
                    scopes=None,
                )
            self.assertEqual(ctx.exception.code, "invalid_scope")

            # Unregistered redirect URI rejected.
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                reloaded.issue_authorization_code(
                    client_id="crewstew-panel",
                    redirect_uri="https://evil.example/callback",
                    code_challenge=challenge,
                    scopes=["relay:send"],
                )
            self.assertEqual(ctx.exception.code, "invalid_redirect_uri")

            # Disallowed scope rejected.
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                reloaded.issue_authorization_code(
                    client_id="crewstew-panel",
                    redirect_uri="https://lowcountrydigitalworks.com/crewstew/callback",
                    code_challenge=challenge,
                    scopes=["relay:read"],
                )
            self.assertEqual(ctx.exception.code, "invalid_scope")

    def test_restart_preserves_access_validity_rotation_reuse_revocation_and_no_plaintext(self) -> None:
        now = [1_798_301_000.0]
        redirect = "http://127.0.0.1:8788/oauth/callback"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oauth_store.json"
            s1 = DurableOAuthStore(
                path,
                clock=lambda: now[0],
                access_ttl_s=90.0,
                refresh_ttl_s=30.0,
                max_family_lifetime_s=120.0,
            )
            s1.register_client(
                client_id="panel-a",
                redirect_uris=[redirect],
                allowed_scopes=["relay:read", "relay:send"],
            )
            s1.register_client(
                client_id="panel-b",
                redirect_uris=[redirect],
                allowed_scopes=["relay:read"],
            )

            verifier = oauth_pkce.generate_code_verifier()
            challenge = oauth_pkce.derive_code_challenge(verifier)
            code = s1.issue_authorization_code(
                client_id="panel-a",
                redirect_uri=redirect,
                code_challenge=challenge,
                scopes=["relay:read", "relay:send"],
            )
            # Plaintext auth code MUST NOT appear on disk.
            self.assertNotIn(code, path.read_text(encoding="utf-8"))

            # Restart before exchanging code.
            s2 = DurableOAuthStore(
                path,
                clock=lambda: now[0],
                access_ttl_s=90.0,
                refresh_ttl_s=30.0,
                max_family_lifetime_s=120.0,
            )
            pair1 = s2.exchange_authorization_code(
                code=code,
                client_id="panel-a",
                redirect_uri=redirect,
                code_verifier=verifier,
            )
            raw_after_exchange = path.read_text(encoding="utf-8")
            self.assertNotIn(pair1.access_token, raw_after_exchange)
            self.assertNotIn(pair1.refresh_token, raw_after_exchange)
            self.assertNotIn(pair1.access_token, repr(pair1))
            self.assertNotIn(pair1.refresh_token, repr(pair1))

            # Restart: code replay refused, access token valid with scopes.
            s3 = DurableOAuthStore(
                path,
                clock=lambda: now[0],
                access_ttl_s=90.0,
                refresh_ttl_s=30.0,
                max_family_lifetime_s=120.0,
            )
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                s3.exchange_authorization_code(
                    code=code,
                    client_id="panel-a",
                    redirect_uri=redirect,
                    code_verifier=verifier,
                )
            self.assertEqual(ctx.exception.code, "invalid_grant")

            claims = s3.verify_access_token(pair1.access_token, required_scopes=["relay:send"])
            self.assertEqual(claims["client_id"], "panel-a")
            self.assertEqual(claims["policy_version"], 1)
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                s3.verify_access_token(pair1.access_token, required_scopes=["relay:admin"])
            self.assertEqual(ctx.exception.code, "insufficient_scope")

            # Rotate refresh token, restart, verify superseded access token is gone.
            pair2 = s3.rotate_refresh_token(refresh_token=pair1.refresh_token, client_id="panel-a")
            self.assertNotIn(pair2.access_token, path.read_text(encoding="utf-8"))
            self.assertNotIn(pair2.refresh_token, path.read_text(encoding="utf-8"))

            s4 = DurableOAuthStore(
                path,
                clock=lambda: now[0],
                access_ttl_s=90.0,
                refresh_ttl_s=30.0,
                max_family_lifetime_s=120.0,
            )
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                s4.verify_access_token(pair1.access_token)
            self.assertEqual(ctx.exception.code, "invalid_token")
            self.assertEqual(s4.verify_access_token(pair2.access_token)["family_id"], pair2.family_id)

            # Wrong client presenting rotated refresh token MUST NOT revoke the family.
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                s4.rotate_refresh_token(refresh_token=pair1.refresh_token, client_id="panel-b")
            self.assertEqual(ctx.exception.code, "invalid_grant")
            self.assertFalse(s4.family_status(pair2.family_id)["revoked"])

            # Advance past refresh_ttl_s (30s) while access_ttl_s (90s) is still valid.
            # purge_expired() MUST be clock-consistent before and after reload.
            now[0] += 45.0
            self.assertEqual(s4.verify_access_token(pair2.access_token)["family_id"], pair2.family_id)
            purged = s4.purge_expired()
            self.assertEqual(purged["purged_families"], 0)
            s5 = DurableOAuthStore(
                path,
                clock=lambda: now[0],
                access_ttl_s=90.0,
                refresh_ttl_s=30.0,
                max_family_lifetime_s=120.0,
            )
            self.assertEqual(s5.verify_access_token(pair2.access_token)["family_id"], pair2.family_id)
            self.assertEqual(s5.index_stats()["active_families"], 1)
            self.assertEqual(s5.index_stats()["refresh_index_size"], 2)

            # Past both refresh_ttl_s and access_ttl_s, still before absolute_expires_at (120s):
            # purge removes expired access AND reopened store keeps access_index_size == 0.
            now[0] += 60.0  # t + 105s < 120s
            purged_mid = s5.purge_expired()
            self.assertEqual(purged_mid["purged_families"], 0)
            self.assertEqual(purged_mid["purged_stale_access"], 1)
            self.assertEqual(s5.index_stats()["access_index_size"], 0)

            s5_reopened = DurableOAuthStore(
                path,
                clock=lambda: now[0],
                access_ttl_s=90.0,
                refresh_ttl_s=30.0,
                max_family_lifetime_s=120.0,
            )
            self.assertEqual(s5_reopened.index_stats()["access_index_size"], 0)
            self.assertFalse(s5_reopened.family_status(pair2.family_id)["access_active"])
            # Rotated-refresh replay MUST still be detected and persist revocation across restart.
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                s5_reopened.rotate_refresh_token(refresh_token=pair1.refresh_token, client_id="panel-a")
            self.assertEqual(ctx.exception.code, "refresh_token_reused")

            s6 = DurableOAuthStore(
                path,
                clock=lambda: now[0],
                access_ttl_s=90.0,
                refresh_ttl_s=30.0,
                max_family_lifetime_s=120.0,
            )
            status = s6.family_status(pair2.family_id)
            self.assertTrue(status["revoked"])
            self.assertTrue(status["reuse_detected"])
            self.assertEqual(s6.index_stats()["access_index_size"], 0)

            # At absolute_expires_at (t + 120s), purge_expired() clears family & replay markers.
            now[0] += 15.0
            purged_final = s6.purge_expired()
            self.assertEqual(purged_final["purged_families"], 1)
            s7 = DurableOAuthStore(
                path,
                clock=lambda: now[0],
                access_ttl_s=90.0,
                refresh_ttl_s=30.0,
                max_family_lifetime_s=120.0,
            )
            self.assertEqual(s7.index_stats()["active_families"], 0)
            self.assertEqual(s7.index_stats()["refresh_index_size"], 0)

    def test_replace_client_policy_invalidates_prior_codes_and_token_families(self) -> None:
        now = [1_798_301_500.0]
        redirect = "https://lowcountrydigitalworks.com/oauth/cb"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oauth_store.json"
            store = DurableOAuthStore(path, clock=lambda: now[0])
            p1 = store.register_client(
                client_id="panel-pol",
                redirect_uris=[redirect],
                allowed_scopes=["relay:read", "relay:send"],
            )
            self.assertEqual(p1.policy_version, 1)

            v1 = oauth_pkce.generate_code_verifier()
            c1 = store.issue_authorization_code(
                client_id="panel-pol",
                redirect_uri=redirect,
                code_challenge=oauth_pkce.derive_code_challenge(v1),
                scopes=["relay:read", "relay:send"],
            )
            pair1 = store.exchange_authorization_code(
                code=c1,
                client_id="panel-pol",
                redirect_uri=redirect,
                code_verifier=v1,
            )

            v2 = oauth_pkce.generate_code_verifier()
            pending_code = store.issue_authorization_code(
                client_id="panel-pol",
                redirect_uri=redirect,
                code_challenge=oauth_pkce.derive_code_challenge(v2),
                scopes=["relay:read"],
            )

            # Replace client policy -> increments policy_version and invalidates prior grants.
            p2 = store.register_client(
                client_id="panel-pol",
                redirect_uris=[redirect],
                allowed_scopes=["relay:read"],
                replace=True,
            )
            self.assertEqual(p2.policy_version, 2)

            reloaded = DurableOAuthStore(path, clock=lambda: now[0])
            # Prior unused auth code is rejected.
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                reloaded.exchange_authorization_code(
                    code=pending_code,
                    client_id="panel-pol",
                    redirect_uri=redirect,
                    code_verifier=v2,
                )
            self.assertEqual(ctx.exception.code, "invalid_grant")

            # Prior access token is rejected.
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                reloaded.verify_access_token(pair1.access_token)
            self.assertEqual(ctx.exception.code, "invalid_token")

            # Prior refresh token is rejected and family is revoked.
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                reloaded.rotate_refresh_token(refresh_token=pair1.refresh_token, client_id="panel-pol")
            self.assertEqual(ctx.exception.code, "invalid_grant")
            self.assertTrue(reloaded.family_status(pair1.family_id)["revoked"])

            # Fresh grant under policy_version=2 works cleanly.
            v3 = oauth_pkce.generate_code_verifier()
            c3 = reloaded.issue_authorization_code(
                client_id="panel-pol",
                redirect_uri=redirect,
                code_challenge=oauth_pkce.derive_code_challenge(v3),
                scopes=["relay:read"],
            )
            pair3 = reloaded.exchange_authorization_code(
                code=c3,
                client_id="panel-pol",
                redirect_uri=redirect,
                code_verifier=v3,
            )
            claims = reloaded.verify_access_token(pair3.access_token)
            self.assertEqual(claims["policy_version"], 2)

    def test_bootstrap_marker_and_missing_initialized_store_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oauth_store.json"
            store = DurableOAuthStore(path, clock=lambda: 1000.0, bootstrap=True)
            self.assertTrue(path.exists())
            doc = json.loads(path.read_text(encoding="utf-8"))
            self.assertIs(doc["bootstrapped"], True)

            # Missing bootstrap marker fails closed.
            bad = dict(doc, bootstrapped=False)
            path.write_text(json.dumps(bad), encoding="utf-8")
            os.chmod(path, 0o600)
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                DurableOAuthStore(path, clock=lambda: 1000.0)
            self.assertEqual(ctx.exception.code, "corrupt_state")

            # Previously initialized store deleted while lock file remains fails closed.
            path.unlink()
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                DurableOAuthStore(path, clock=lambda: 1000.0)
            self.assertEqual(ctx.exception.code, "corrupt_state")

            # Existing in-process handle also fails closed if file disappears.
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                store.list_client_ids()
            self.assertEqual(ctx.exception.code, "corrupt_state")

    def test_clock_sampled_inside_lock(self) -> None:
        events: list[str] = []

        def tracked_clock() -> float:
            events.append("clock")
            return 1000.0

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oauth_store.json"
            store = DurableOAuthStore(path, clock=tracked_clock)
            orig_lock = store._lock_context

            class _TrackedLock:
                def __init__(self, inner) -> None:
                    self._inner = inner

                def __enter__(self):
                    events.append("lock_enter")
                    return self._inner.__enter__()

                def __exit__(self, *args):
                    events.append("lock_exit")
                    return self._inner.__exit__(*args)

            store._lock_context = lambda: _TrackedLock(orig_lock())  # type: ignore[method-assign]
            store.register_client(
                client_id="clock-client",
                redirect_uris=["https://lowcountrydigitalworks.com/cb"],
                allowed_scopes=["relay:read"],
            )
            self.assertEqual(events, ["lock_enter", "clock", "lock_exit"])

    def test_failed_exchange_consumes_code_durably(self) -> None:
        now = [1_798_302_000.0]
        redirect = "https://lowcountrydigitalworks.com/oauth/cb"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oauth_store.json"
            store = DurableOAuthStore(path, clock=lambda: now[0])
            store.register_client(
                client_id="cli",
                redirect_uris=[redirect],
                allowed_scopes=["relay:read"],
            )
            verifier = oauth_pkce.generate_code_verifier()
            challenge = oauth_pkce.derive_code_challenge(verifier)
            code = store.issue_authorization_code(
                client_id="cli",
                redirect_uri=redirect,
                code_challenge=challenge,
            )
            with self.assertRaises(oauth_pkce.OAuthError):
                store.exchange_authorization_code(
                    code=code,
                    client_id="cli",
                    redirect_uri=redirect,
                    code_verifier="x" * 50,
                )
            reloaded = DurableOAuthStore(path, clock=lambda: now[0])
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                reloaded.exchange_authorization_code(
                    code=code,
                    client_id="cli",
                    redirect_uri=redirect,
                    code_verifier=verifier,
                )
            self.assertEqual(ctx.exception.code, "invalid_grant")

    def test_capacity_exhaustion_fails_closed(self) -> None:
        now = [1_798_303_000.0]
        redirect = "https://lowcountrydigitalworks.com/oauth/cb"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oauth_store.json"
            store = DurableOAuthStore(
                path,
                clock=lambda: now[0],
                max_clients=1,
                max_active_codes=1,
                max_active_families=1,
                max_rotations_per_family=1,
            )
            store.register_client(
                client_id="c1",
                redirect_uris=[redirect],
                allowed_scopes=["relay:read"],
            )
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                store.register_client(
                    client_id="c2",
                    redirect_uris=[redirect],
                    allowed_scopes=["relay:read"],
                )
            self.assertEqual(ctx.exception.code, "server_error")

            v1 = oauth_pkce.generate_code_verifier()
            c1 = store.issue_authorization_code(
                client_id="c1",
                redirect_uri=redirect,
                code_challenge=oauth_pkce.derive_code_challenge(v1),
            )
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                store.issue_authorization_code(
                    client_id="c1",
                    redirect_uri=redirect,
                    code_challenge=oauth_pkce.derive_code_challenge(v1),
                )
            self.assertEqual(ctx.exception.code, "server_error")

            p1 = store.exchange_authorization_code(
                code=c1,
                client_id="c1",
                redirect_uri=redirect,
                code_verifier=v1,
            )
            v2 = oauth_pkce.generate_code_verifier()
            c2 = store.issue_authorization_code(
                client_id="c1",
                redirect_uri=redirect,
                code_challenge=oauth_pkce.derive_code_challenge(v2),
            )
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                store.exchange_authorization_code(
                    code=c2,
                    client_id="c1",
                    redirect_uri=redirect,
                    code_verifier=v2,
                )
            self.assertEqual(ctx.exception.code, "server_error")

            p2 = store.rotate_refresh_token(refresh_token=p1.refresh_token, client_id="c1")
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                store.rotate_refresh_token(refresh_token=p2.refresh_token, client_id="c1")
            self.assertEqual(ctx.exception.code, "invalid_grant")

    def test_fail_closed_on_corrupt_unknown_fields_duplicates_symlink_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oauth_store.json"
            store = DurableOAuthStore(path, clock=lambda: 1000.0)
            store.register_client(
                client_id="c1",
                redirect_uris=["https://lowcountrydigitalworks.com/cb"],
                allowed_scopes=["relay:read"],
            )
            valid_doc = json.loads(path.read_text(encoding="utf-8"))

            # Unknown top-level field.
            bad_top = dict(valid_doc, unexpected=True)
            path.write_text(json.dumps(bad_top), encoding="utf-8")
            os.chmod(path, 0o600)
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                DurableOAuthStore(path)
            self.assertEqual(ctx.exception.code, "corrupt_state")

            # Unknown client policy field.
            bad_pol = json.loads(json.dumps(valid_doc))
            bad_pol["clients"]["c1"]["extra_policy_flag"] = True
            path.write_text(json.dumps(bad_pol), encoding="utf-8")
            os.chmod(path, 0o600)
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                DurableOAuthStore(path)
            self.assertEqual(ctx.exception.code, "corrupt_state")

            # Wrong schema.
            bad_schema = dict(valid_doc, schema="wrong-schema-v0")
            path.write_text(json.dumps(bad_schema), encoding="utf-8")
            os.chmod(path, 0o600)
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                DurableOAuthStore(path)
            self.assertEqual(ctx.exception.code, "corrupt_state")

            # Duplicate JSON keys.
            path.write_text(
                f'{{"schema":"{OAUTH_STORE_SCHEMA}","schema":"{OAUTH_STORE_SCHEMA}"}}',
                encoding="utf-8",
            )
            os.chmod(path, 0o600)
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                DurableOAuthStore(path)
            self.assertEqual(ctx.exception.code, "corrupt_state")

            # Non-finite NaN constant.
            bad_nan = json.dumps(valid_doc).replace("1000.0", "NaN", 1)
            path.write_text(bad_nan, encoding="utf-8")
            os.chmod(path, 0o600)
            with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                DurableOAuthStore(path)
            self.assertEqual(ctx.exception.code, "corrupt_state")

            # Widened permissions on POSIX.
            if os.name == "posix":
                path.write_text(json.dumps(valid_doc), encoding="utf-8")
                os.chmod(path, 0o644)
                with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                    DurableOAuthStore(path)
                self.assertEqual(ctx.exception.code, "corrupt_state")

                # Symlink refused.
                link = Path(tmp) / "oauth_link.json"
                link.symlink_to(path)
                with self.assertRaises(oauth_pkce.OAuthError) as ctx:
                    DurableOAuthStore(link)
                self.assertEqual(ctx.exception.code, "corrupt_state")


class TestTR460LiveSessionStats(unittest.TestCase):
    def test_live_sessions_excludes_expired_grants_while_retained_counts_them(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            now_box = [1000.0]
            store_path = Path(td) / "oauth_store.json"
            store = DurableOAuthStore(
                store_path,
                clock=lambda: now_box[0],
                access_ttl_s=60,
                refresh_ttl_s=120,
                max_family_lifetime_s=180,
            )
            store.register_client(
                client_id="client-live",
                redirect_uris=["https://example.com/cb"],
                allowed_scopes=["relay:read"],
            )
            verifier = oauth_pkce.generate_code_verifier()
            challenge = oauth_pkce.derive_code_challenge(verifier)
            code = store.issue_authorization_code(
                client_id="client-live",
                redirect_uri="https://example.com/cb",
                scopes=["relay:read"],
                code_challenge=challenge,
                code_challenge_method="S256",
            )
            store.exchange_authorization_code(
                code=code,
                client_id="client-live",
                redirect_uri="https://example.com/cb",
                code_verifier=verifier,
            )
            now_box[0] = 1010.0
            active_stats = store.index_stats()
            self.assertEqual(active_stats["live_sessions"], 1)
            self.assertEqual(active_stats["unrevoked_families"], 1)
            self.assertEqual(active_stats["retained_unrevoked_families"], 1)

            now_box[0] = 2000.0
            expired_stats = store.index_stats()
            self.assertEqual(expired_stats["live_sessions"], 0)
            self.assertEqual(expired_stats["unrevoked_families"], 0)
            self.assertEqual(expired_stats["retained_unrevoked_families"], 1)


if __name__ == "__main__":
    unittest.main()
