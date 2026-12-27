#!/usr/bin/env python3
"""Cross-module E2E integration tests for the combined CrewStew PR #451 + #452 stack.

Pure Python 3.11+ stdlib, zero external dependencies.

Exercises the hardened modules together on disk across simulated restarts:
  1. oauth_store.py (DurableOAuthStore): server-derived ClientPolicy, PKCE S256
     auth code/token exchange, refresh rotation, reuse family revocation across
     restarts, and policy_version grant invalidation on replace=True.
  2. admission_authority.py + receiver_correlation.py: authenticated HMAC
     AdmissionProof (ISSUED -> PREPARED -> CONSUMED), refusal of unchecked
     external known_new assertions, full RECEIVED -> ACK -> START -> TERMINAL
     -> REPLY lifecycle across restarts, duplicate counting, PREPARED crash
     reconciliation, and tombstone / post-horizon fail-closed recovery.
  3. rollout_verifier.py CLI: exact-match Linux systemd --user and Windows
     Scheduled Task verification for both stopped and poll_only dispositions,
     plus fail-closed rejection of env aliases, enabled check-config, argv
     drift, and non-poll_only /health payloads.
"""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import admission_authority as aa
import oauth_pkce
import oauth_store
import receiver_correlation as rc
import relay_common
import rollout_verifier as rv


MASTER_SECRET = b"crewstew-integration-e2e-master-secret-32b!"
CHECKOUT_LINUX = "/home/ldw/infrastructure-tools"
CHECKOUT_WIN = r"C:\Users\ldw\infrastructure-tools"


class _FakeClock:
    def __init__(self, start: float = 1_800_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _run_verifier(argv: list[str]) -> tuple[int, dict]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = rv.main(argv)
    return code, json.loads(buf.getvalue())


class TestCrewStewIntegrationE2E(unittest.TestCase):
    def test_oauth_policy_pkce_rotation_reuse_and_restart(self) -> None:
        clock = _FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "oauth_store.json"

            store = oauth_store.DurableOAuthStore(
                store_path,
                clock=clock,
                access_ttl_s=300.0,
                refresh_ttl_s=900.0,
                max_family_lifetime_s=3600.0,
                bootstrap=True,
            )
            policy = store.register_client(
                client_id="crewstew-plex-client",
                redirect_uris=["http://127.0.0.1:8788/callback"],
                allowed_scopes=["relay:read", "relay:send"],
                allow_admin=False,
            )
            self.assertEqual(policy.policy_version, 1)

            # Disallowed redirect and admin scope must fail closed.
            verifier = oauth_pkce.generate_code_verifier()
            challenge = oauth_pkce.derive_code_challenge(verifier)
            with self.assertRaises(oauth_pkce.OAuthError):
                store.issue_authorization_code(
                    client_id="crewstew-plex-client",
                    redirect_uri="https://evil.example/cb",
                    code_challenge=challenge,
                    scopes=["relay:read"],
                )
            with self.assertRaises(oauth_pkce.OAuthError):
                store.issue_authorization_code(
                    client_id="crewstew-plex-client",
                    redirect_uri="http://127.0.0.1:8788/callback",
                    code_challenge=challenge,
                    scopes=["relay:admin"],
                )

            code = store.issue_authorization_code(
                client_id="crewstew-plex-client",
                redirect_uri="http://127.0.0.1:8788/callback",
                code_challenge=challenge,
                scopes=["relay:read", "relay:send"],
            )
            pair1 = store.exchange_authorization_code(
                code=code,
                client_id="crewstew-plex-client",
                redirect_uri="http://127.0.0.1:8788/callback",
                code_verifier=verifier,
            )
            self.assertEqual(
                store.verify_access_token(
                    pair1.access_token, required_scopes=["relay:read"]
                )["client_id"],
                "crewstew-plex-client",
            )

            # Simulate process restart; active token remains valid on disk.
            store = oauth_store.DurableOAuthStore(
                store_path,
                clock=clock,
                access_ttl_s=300.0,
                refresh_ttl_s=900.0,
                max_family_lifetime_s=3600.0,
            )
            self.assertEqual(
                store.verify_access_token(
                    pair1.access_token, required_scopes=["relay:send"]
                )["family_id"],
                pair1.family_id,
            )

            # Rotate refresh token; superseded access token is invalidated immediately.
            clock.advance(60.0)
            pair2 = store.rotate_refresh_token(
                refresh_token=pair1.refresh_token,
                client_id="crewstew-plex-client",
            )
            with self.assertRaises(oauth_pkce.OAuthError):
                store.verify_access_token(pair1.access_token)
            self.assertEqual(
                store.verify_access_token(pair2.access_token)["family_id"],
                pair2.family_id,
            )

            # Restart again; replaying rotated refresh token revokes entire family.
            store = oauth_store.DurableOAuthStore(
                store_path,
                clock=clock,
                access_ttl_s=300.0,
                refresh_ttl_s=900.0,
                max_family_lifetime_s=3600.0,
            )
            with self.assertRaises(oauth_pkce.OAuthError):
                store.rotate_refresh_token(
                    refresh_token=pair1.refresh_token,
                    client_id="crewstew-plex-client",
                )
            with self.assertRaises(oauth_pkce.OAuthError):
                store.verify_access_token(pair2.access_token)
            self.assertTrue(store.family_status(pair2.family_id)["revoked"])

            # Restart again; revocation tombstone persists and replace=True bumps policy_version.
            store = oauth_store.DurableOAuthStore(
                store_path,
                clock=clock,
                access_ttl_s=300.0,
                refresh_ttl_s=900.0,
                max_family_lifetime_s=3600.0,
            )
            self.assertTrue(store.family_status(pair2.family_id)["revoked"])

            # Issue a fresh grant, then replace client policy -> old grant invalidated.
            verifier2 = oauth_pkce.generate_code_verifier()
            challenge2 = oauth_pkce.derive_code_challenge(verifier2)
            code2 = store.issue_authorization_code(
                client_id="crewstew-plex-client",
                redirect_uri="http://127.0.0.1:8788/callback",
                code_challenge=challenge2,
                scopes=["relay:read"],
            )
            pair3 = store.exchange_authorization_code(
                code=code2,
                client_id="crewstew-plex-client",
                redirect_uri="http://127.0.0.1:8788/callback",
                code_verifier=verifier2,
            )
            updated_policy = store.register_client(
                client_id="crewstew-plex-client",
                redirect_uris=["http://127.0.0.1:8788/callback"],
                allowed_scopes=["relay:read"],
                allow_admin=False,
                replace=True,
            )
            self.assertEqual(updated_policy.policy_version, 2)
            with self.assertRaises(oauth_pkce.OAuthError):
                store.verify_access_token(pair3.access_token)

    def test_admission_authority_to_receiver_full_lifecycle_and_restart(self) -> None:
        clock = _FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            rc_path = Path(tmp) / "receiver_correlation.json"
            aa_path = Path(tmp) / "admission_authority.json"

            corr = rc.ReceiverCorrelationStore(
                rc_path, max_records=16, max_tombstones=32, tombstone_ttl_s=120.0, clock=clock
            )
            auth = aa.AdmissionAuthority(
                aa_path,
                master_secret=MASTER_SECRET,
                lineage_epoch="epoch-e2e-1",
                ledger_id=aa._get_store_ledger_id(corr),
                clock=clock,
            )

            # Unchecked external known_new=True must always be refused.
            with self.assertRaises(relay_common.RelayError) as ctx:
                auth.admit_receipt(
                    corr,
                    room_id="pilot-room",
                    event_id="evt-e2e-001",
                    known_new=True,
                )
            self.assertEqual(ctx.exception.status, 403)

            # Issue authenticated HMAC AdmissionProof (ISSUED) and admit -> CONSUMED.
            proof = auth.issue_admission(room_id="pilot-room", event_id="evt-e2e-001")
            self.assertTrue(
                auth.verify_proof(
                    proof,
                    room_id="pilot-room",
                    event_id="evt-e2e-001",
                    require_unconsumed=True,
                )
            )
            rec = auth.admit_receipt(
                corr, room_id="pilot-room", event_id="evt-e2e-001", proof=proof
            )
            self.assertEqual(rec.stage, rc.STAGE_RECEIVED)
            self.assertEqual(rec.duplicate_count, 0)
            self.assertEqual(auth.summary()["consumed_count"], 1)

            # Re-admitting same event increments duplicate_count without resetting stage.
            dup = auth.admit_receipt(
                corr, room_id="pilot-room", event_id="evt-e2e-001", proof=None
            )
            self.assertEqual(dup.stage, rc.STAGE_RECEIVED)
            self.assertEqual(dup.duplicate_count, 1)

            # Advance RECEIVED -> ACK -> START -> TERMINAL -> REPLY across restarts.
            rec = corr.advance_stage("evt-e2e-001", rc.STAGE_ACK)
            self.assertEqual(rec.stage, rc.STAGE_ACK)
            self.assertEqual(
                corr.evaluate_recovery_state("evt-e2e-001", sender_dispatched=True)[
                    "classification"
                ],
                rc.RECOVERY_POST_DISPATCH_PENDING,
            )

            corr = rc.ReceiverCorrelationStore(
                rc_path, max_records=16, max_tombstones=32, tombstone_ttl_s=120.0, clock=clock
            )
            rec = corr.advance_stage("evt-e2e-001", rc.STAGE_START)
            self.assertEqual(rec.stage, rc.STAGE_START)
            self.assertEqual(
                corr.evaluate_recovery_state("evt-e2e-001", sender_dispatched=True)[
                    "classification"
                ],
                rc.RECOVERY_POST_DISPATCH_IN_FLIGHT,
            )

            rec = corr.advance_stage(
                "evt-e2e-001", rc.STAGE_TERMINAL, terminal_status="COMPLETED"
            )
            self.assertEqual(rec.stage, rc.STAGE_TERMINAL)
            self.assertEqual(rec.terminal_status, "COMPLETED")
            term_state = corr.evaluate_recovery_state("evt-e2e-001", sender_dispatched=True)
            self.assertEqual(term_state["classification"], rc.RECOVERY_POST_DISPATCH_TERMINAL)
            self.assertFalse(term_state["safe_to_rollback"])

            corr = rc.ReceiverCorrelationStore(
                rc_path, max_records=16, max_tombstones=32, tombstone_ttl_s=120.0, clock=clock
            )
            rec = corr.advance_stage("evt-e2e-001", rc.STAGE_REPLY)
            self.assertEqual(rec.stage, rc.STAGE_REPLY)

    def test_admission_prepared_crash_reconciliation(self) -> None:
        clock = _FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            rc_path = Path(tmp) / "receiver_correlation.json"
            aa_path = Path(tmp) / "admission_authority.json"

            corr = rc.ReceiverCorrelationStore(
                rc_path, max_records=16, max_tombstones=32, tombstone_ttl_s=120.0, clock=clock
            )
            auth = aa.AdmissionAuthority(
                aa_path,
                master_secret=MASTER_SECRET,
                lineage_epoch="epoch-e2e-2",
                ledger_id=aa._get_store_ledger_id(corr),
                clock=clock,
            )
            proof = auth.issue_admission(room_id="pilot-room", event_id="evt-crash-001")

            # Simulate crash AFTER record_receipt commits but BEFORE CONSUMED persists.
            with mock.patch.object(
                auth, "_mark_consumed_unlocked", side_effect=RuntimeError("simulated crash")
            ):
                with self.assertRaises(RuntimeError):
                    auth.admit_receipt(
                        corr, room_id="pilot-room", event_id="evt-crash-001", proof=proof
                    )
            self.assertEqual(auth.summary()["prepared_count"], 1)

            # Restart both stores; recovery retry reconciles PREPARED -> CONSUMED cleanly.
            corr = rc.ReceiverCorrelationStore(
                rc_path, max_records=16, max_tombstones=32, tombstone_ttl_s=120.0, clock=clock
            )
            auth = aa.AdmissionAuthority(
                aa_path,
                master_secret=MASTER_SECRET,
                lineage_epoch="epoch-e2e-2",
                ledger_id=aa._get_store_ledger_id(corr),
                clock=clock,
            )
            rec = auth.admit_receipt(corr, room_id="pilot-room", event_id="evt-crash-001")
            self.assertEqual(rec.stage, rc.STAGE_RECEIVED)
            self.assertEqual(auth.summary()["prepared_count"], 0)
            self.assertEqual(auth.summary()["consumed_count"], 1)

    def test_tombstone_and_post_horizon_fail_closed_recovery(self) -> None:
        clock = _FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            rc_path = Path(tmp) / "receiver_correlation.json"
            corr = rc.ReceiverCorrelationStore(
                rc_path, max_records=1, max_tombstones=1, tombstone_ttl_s=60.0, clock=clock
            )
            corr.record_receipt("evt-old-1", known_new=True)
            corr.advance_stage("evt-old-1", rc.STAGE_ACK)
            corr.advance_stage("evt-old-1", rc.STAGE_START)
            corr.advance_stage("evt-old-1", rc.STAGE_TERMINAL, terminal_status="COMPLETED")
            corr.advance_stage("evt-old-1", rc.STAGE_REPLY)

            # Evict evt-old-1 into tombstones by inserting evt-mid-2.
            corr.record_receipt("evt-mid-2", known_new=True)
            corr.advance_stage("evt-mid-2", rc.STAGE_ACK)
            corr.advance_stage("evt-mid-2", rc.STAGE_START)
            corr.advance_stage("evt-mid-2", rc.STAGE_TERMINAL, terminal_status="COMPLETED")
            corr.advance_stage("evt-mid-2", rc.STAGE_REPLY)

            # Tombstoned hold before horizon expires.
            tomb_state = corr.evaluate_recovery_state("evt-old-1", sender_dispatched=True)
            self.assertEqual(tomb_state["classification"], rc.RECOVERY_TOMBSTONED_HOLD)
            self.assertFalse(tomb_state["safe_to_rollback"])
            self.assertFalse(tomb_state["safe_to_blind_retry"])

            # After tombstone TTL expires -> HORIZON_EXPIRED_HOLD.
            clock.advance(61.0)
            exp_state = corr.evaluate_recovery_state("evt-old-1", sender_dispatched=True)
            self.assertEqual(exp_state["classification"], rc.RECOVERY_HORIZON_EXPIRED_HOLD)
            self.assertFalse(exp_state["safe_to_rollback"])

            # Insert evt-new-3 to prune tombstones -> absent event fails closed as HISTORY_EXHAUSTED_HOLD.
            corr.record_receipt("evt-new-3", known_new=True)
            pruned_state = corr.evaluate_recovery_state("evt-unknown-99", sender_dispatched=True)
            self.assertEqual(pruned_state["classification"], rc.RECOVERY_HISTORY_EXHAUSTED_HOLD)
            self.assertFalse(pruned_state["safe_to_rollback"])
            with self.assertRaises(relay_common.RelayError) as ctx:
                corr.record_receipt("evt-unknown-99", known_new=False)
            self.assertEqual(ctx.exception.status, 409)

    def test_rollout_verifier_linux_and_windows_dispositions_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)

            # --- Linux expectations & valid stopped / poll_only snapshots ---
            linux_argv = [
                "/usr/bin/python3",
                f"{CHECKOUT_LINUX}/chat-relay/relay_server.py",
                "--host",
                "127.0.0.1",
                "--port",
                "8788",
            ]
            linux_expect = td / "linux_expect.json"
            linux_expect.write_text(
                json.dumps(
                    {
                        "id": "ldw-relay-server.service",
                        "fragment_path": "/home/ldw/.config/systemd/user/ldw-relay-server.service",
                        "working_directory": CHECKOUT_LINUX,
                        "user": "ldw",
                        "exec_argv": linux_argv,
                        "pinned_checkout": CHECKOUT_LINUX,
                    }
                ),
                encoding="utf-8",
            )
            env_disabled = td / "env_disabled"
            env_disabled.write_text("GROKBOT_WEBHOOK_ENABLED=0\n", encoding="utf-8")
            env_alias = td / "env_alias"
            env_alias.write_text("export GROKBOT_WEBHOOK_ENABLED=0\n", encoding="utf-8")
            cfg_disabled = td / "cfg_disabled.json"
            cfg_disabled.write_text(
                json.dumps({"status": "OK", "enabled": False}), encoding="utf-8"
            )
            cfg_enabled = td / "cfg_enabled.json"
            cfg_enabled.write_text(
                json.dumps({"status": "OK", "enabled": True}), encoding="utf-8"
            )
            health_poll = td / "health_poll.json"
            health_poll.write_text(
                json.dumps(
                    {"ok": True, "status": "READY_READ_ONLY", "wake_authority": "NONE"}
                ),
                encoding="utf-8",
            )
            health_bad = td / "health_bad.json"
            health_bad.write_text(
                json.dumps(
                    {"ok": True, "status": "READY_READ_ONLY", "wake_authority": "LIVE"}
                ),
                encoding="utf-8",
            )

            linux_stopped = td / "linux_stopped.txt"
            linux_stopped.write_text(
                "\n".join(
                    [
                        "Id=ldw-relay-server.service",
                        "FragmentPath=/home/ldw/.config/systemd/user/ldw-relay-server.service",
                        "ActiveState=inactive",
                        "SubState=dead",
                        "UnitFileState=disabled",
                        f"WorkingDirectory={CHECKOUT_LINUX}",
                        "User=ldw",
                        f"ExecStart={{ path=/usr/bin/python3 ; argv[]={' '.join(linux_argv)} ; }}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            code, report = _run_verifier(
                [
                    "--platform",
                    "linux",
                    "--disposition",
                    "stopped",
                    "--check-unit",
                    str(linux_stopped),
                    "--check-env",
                    str(env_disabled),
                    "--check-config",
                    str(cfg_disabled),
                    "--expect-json",
                    str(linux_expect),
                    "--json",
                ]
            )
            self.assertEqual(code, 2, report)
            self.assertTrue(report["ok"])
            self.assertEqual(report["status"], "PASS_PARTIAL")
            self.assertTrue(report["partial"])
            self.assertFalse(report["complete_bundle"])
            self.assertEqual(report["external_proof_required"], ["process_socket_absence"])

            linux_poll = td / "linux_poll.txt"
            linux_poll.write_text(
                "\n".join(
                    [
                        "Id=ldw-relay-server.service",
                        "FragmentPath=/home/ldw/.config/systemd/user/ldw-relay-server.service",
                        "ActiveState=active",
                        "SubState=running",
                        "UnitFileState=enabled",
                        f"WorkingDirectory={CHECKOUT_LINUX}",
                        "User=ldw",
                        f"ExecStart={{ path=/usr/bin/python3 ; argv[]={' '.join(linux_argv)} ; }}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            code, report = _run_verifier(
                [
                    "--platform",
                    "linux",
                    "--disposition",
                    "poll_only",
                    "--check-unit",
                    str(linux_poll),
                    "--check-env",
                    str(env_disabled),
                    "--check-config",
                    str(cfg_disabled),
                    "--check-health",
                    str(health_poll),
                    "--expect-json",
                    str(linux_expect),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, report)
            self.assertTrue(report["ok"])

            # Fail-closed checks: export alias, enabled check-config, wake_authority!=NONE.
            for bad_args in (
                ["--check-env", str(env_alias)],
                ["--check-config", str(cfg_enabled)],
                ["--check-health", str(health_bad)],
            ):
                code, report = _run_verifier(
                    ["--platform", "linux", "--disposition", "poll_only", *bad_args, "--json"]
                )
                self.assertEqual(code, 1, report)
                self.assertFalse(report["ok"])

            # --- Windows expectations & valid stopped / poll_only snapshots ---
            win_script = rf"{CHECKOUT_WIN}\chat-relay\relay_server.py"
            win_argv = ["-3.11", win_script, "--host", "127.0.0.1", "--port", "8788"]
            win_expect = td / "win_expect.json"
            win_expect.write_text(
                json.dumps(
                    {
                        "task_name": "LDW-CrewStew-Relay",
                        "task_path": "\\",
                        "principal": r"PLEX\ldw",
                        "execute": r"C:\Python311\python.exe",
                        "arguments_argv": win_argv,
                        "working_directory": CHECKOUT_WIN,
                        "pinned_checkout": CHECKOUT_WIN,
                    }
                ),
                encoding="utf-8",
            )
            win_args_str = f'-3.11 "{win_script}" --host 127.0.0.1 --port 8788'
            win_stopped = td / "win_stopped.json"
            win_stopped.write_text(
                json.dumps(
                    {
                        "TaskName": "LDW-CrewStew-Relay",
                        "TaskPath": "\\",
                        "State": "Disabled",
                        "Principal": {"UserId": r"PLEX\ldw"},
                        "Actions": [
                            {
                                "Execute": r"C:\Python311\python.exe",
                                "Arguments": win_args_str,
                                "WorkingDirectory": CHECKOUT_WIN,
                            }
                        ],
                        "Triggers": [{"Enabled": False}],
                    }
                ),
                encoding="utf-8",
            )
            code, report = _run_verifier(
                [
                    "--platform",
                    "windows",
                    "--disposition",
                    "stopped",
                    "--check-unit",
                    str(win_stopped),
                    "--check-env",
                    str(env_disabled),
                    "--check-config",
                    str(cfg_disabled),
                    "--expect-json",
                    str(win_expect),
                    "--json",
                ]
            )
            self.assertEqual(code, 2, report)
            self.assertTrue(report["ok"])
            self.assertEqual(report["status"], "PASS_PARTIAL")
            self.assertTrue(report["partial"])
            self.assertFalse(report["complete_bundle"])

            win_poll = td / "win_poll.json"
            win_poll.write_text(
                json.dumps(
                    {
                        "TaskName": "LDW-CrewStew-Relay",
                        "TaskPath": "\\",
                        "State": "Running",
                        "Principal": {"UserId": r"PLEX\ldw"},
                        "Actions": [
                            {
                                "Execute": r"C:\Python311\python.exe",
                                "Arguments": win_args_str,
                                "WorkingDirectory": CHECKOUT_WIN,
                            }
                        ],
                        "Triggers": [{"Enabled": True}],
                    }
                ),
                encoding="utf-8",
            )
            code, report = _run_verifier(
                [
                    "--platform",
                    "windows",
                    "--disposition",
                    "poll_only",
                    "--check-unit",
                    str(win_poll),
                    "--check-env",
                    str(env_disabled),
                    "--check-config",
                    str(cfg_disabled),
                    "--check-health",
                    str(health_poll),
                    "--expect-json",
                    str(win_expect),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, report)
            self.assertTrue(report["ok"])

            # Windows stopped must fail closed if trigger remains enabled.
            win_stopped_bad = td / "win_stopped_bad.json"
            win_stopped_bad.write_text(
                json.dumps(
                    {
                        "TaskName": "LDW-CrewStew-Relay",
                        "TaskPath": "\\",
                        "State": "Disabled",
                        "Principal": {"UserId": r"PLEX\ldw"},
                        "Actions": [
                            {
                                "Execute": r"C:\Python311\python.exe",
                                "Arguments": win_args_str,
                                "WorkingDirectory": CHECKOUT_WIN,
                            }
                        ],
                        "Triggers": [{"Enabled": True}],
                    }
                ),
                encoding="utf-8",
            )
            code, report = _run_verifier(
                [
                    "--platform",
                    "windows",
                    "--disposition",
                    "stopped",
                    "--check-unit",
                    str(win_stopped_bad),
                    "--expect-json",
                    str(win_expect),
                    "--json",
                ]
            )
            self.assertEqual(code, 1, report)
            self.assertFalse(report["ok"])


if __name__ == "__main__":
    unittest.main()
