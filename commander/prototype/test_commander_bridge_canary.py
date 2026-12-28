"""Actual existing signed dispatcher integration, no network or admin."""
import tempfile
import unittest
import uuid
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from commander_bridge_canary import CanaryBridge, Request, OPERATION, FIXED_OUTPUT
from local_tool_loopback_harness import LocalToolLoopbackHarness
from session import OwnerPolicy


class CommanderBridgeCanaryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now = [2000]
        self.path = Path(tmp.name) / "host.db"
        self.harness = LocalToolLoopbackHarness(
            Ed25519PrivateKey.generate(),
            OwnerPolicy("fixture-policy", "fixture-operator", "fixture-host", "MAINTAIN", 30),
            Path(tmp.name), clock=lambda: self.now[0], use_host_journal=True,
            journal_path=self.path)
        self.harness.issue_grant(20)
        self.assertEqual(self.harness.invoke("session_open", {})["state"], "SESSION_OPEN")
        self.dispatcher = self.harness._dispatcher
        self.bridge = CanaryBridge(self.dispatcher, "fixture-bridge", clock=lambda: self.now[0])
        self.req = Request("1.0", str(uuid.uuid4()), "fixture-bridge", OPERATION,
                           2000, 2010, "key-1", "corr-1", {})

    def test_actual_subprocess_and_exact_replay(self):
        with patch.object(self.dispatcher, "dispatch", wraps=self.dispatcher.dispatch) as call:
            first = self.bridge.run(self.req)
            self.assertEqual((first.status, first.output), ("PASS", FIXED_OUTPUT))
            self.assertEqual(first.dispatch_id, self.req.dispatch_id)
            self.assertEqual(first.correlation_id, self.req.correlation_id)
            self.assertEqual(first.idempotency_key, self.req.idempotency_key)
            self.assertEqual(self.bridge.run(self.req), first)
            call.assert_called_once_with("run_fixed_canary", {"command_id": self.req.dispatch_id})

    def test_replay_conflicts(self):
        self.assertEqual(self.bridge.run(self.req).status, "PASS")
        for req in (replace(self.req, correlation_id="other"),
                    replace(self.req, idempotency_key="other"),
                    replace(self.req, expires_at=2011),
                    replace(self.req, dispatch_id=str(uuid.uuid4()))):
            self.assertEqual(self.bridge.run(req).status, "BLOCKED")

    def test_argument_injection_and_unapproved_operations(self):
        with patch.object(self.dispatcher, "dispatch") as call:
            for req in (replace(self.req, args={"host": "other"}),
                        replace(self.req, args={"command": "untrusted"}),
                        replace(self.req, operation="shell.run"),
                        replace(self.req, dispatch_id="invalid"),
                        replace(self.req, protocol_version="2.0"),
                        replace(self.req, expires_at=2100),
                        replace(self.req, bridge_id="wrong"),
                        replace(self.req, issued_at=True)):
                self.assertEqual(self.bridge.run(req).status, "BLOCKED")
            call.assert_not_called()

    def test_request_expiry_even_for_cached_result(self):
        self.assertEqual(self.bridge.run(self.req).status, "PASS")
        self.now[0] = 2010
        self.assertEqual(self.bridge.run(self.req).status, "STALE")

    def test_signed_grant_expiry(self):
        self.now[0] = 2021
        self.assertEqual(self.bridge.run(replace(self.req, issued_at=2021, expires_at=2025)).status,
                         "BLOCKED")

    def test_revoked_session_does_not_return_cached_receipt(self):
        self.assertEqual(self.bridge.run(self.req).status, "PASS")
        self.harness.invoke("session_close", {})
        self.assertEqual(self.bridge.run(self.req).status, "BLOCKED")

    def test_ambiguous_effect_never_retried(self):
        with patch.object(self.dispatcher, "dispatch", side_effect=RuntimeError("secret")) as call:
            result = self.bridge.run(self.req)
            self.assertEqual(result.status, "AMBIGUOUS")
            self.assertNotIn("secret", repr(result))
            self.assertEqual(self.bridge.run(self.req), result)
            new_req = replace(self.req, dispatch_id=str(uuid.uuid4()), idempotency_key="key-2")
            self.assertEqual(self.bridge.run(new_req).reason, "AMBIGUOUS_SESSION_QUARANTINED")
            call.assert_called_once()

    def test_interrupt_leaves_reservation_and_quarantine(self):
        with patch.object(self.dispatcher, "dispatch", side_effect=KeyboardInterrupt) as call:
            with self.assertRaises(KeyboardInterrupt):
                self.bridge.run(self.req)
            self.assertEqual(self.bridge.run(self.req).status, "AMBIGUOUS")
            new_req = replace(self.req, dispatch_id=str(uuid.uuid4()), idempotency_key="key-2")
            self.assertEqual(self.bridge.run(new_req).reason, "AMBIGUOUS_SESSION_QUARANTINED")
            call.assert_called_once()

    def test_public_guard_rejects_wrong_session(self):
        with self.assertRaises(ValueError):
            with self.dispatcher.guard_session(str(uuid.uuid4())):
                self.fail("wrong session admitted")

    def test_expiration_rechecked_inside_session_guard(self):
        from contextlib import contextmanager
        original = self.dispatcher.guard_session

        @contextmanager
        def delay(expected):
            with original(expected) as journal:
                self.now[0] = 2010
                yield journal

        with patch.object(self.dispatcher, "guard_session", side_effect=delay):
            with patch.object(self.dispatcher, "dispatch") as call:
                self.assertEqual(self.bridge.run(self.req).status, "STALE")
                call.assert_not_called()

    def test_reconstructed_adapter_replays_without_effect(self):
        self.assertEqual(self.bridge.run(self.req).status, "PASS")
        fresh = CanaryBridge(self.dispatcher, "fixture-bridge", clock=lambda: self.now[0])
        with patch.object(self.dispatcher, "dispatch") as call:
            self.assertEqual(fresh.run(self.req).status, "PASS")
            call.assert_not_called()

    def test_ambiguous_blocks_new_adapter_and_new_session(self):
        with patch.object(self.dispatcher, "dispatch", side_effect=RuntimeError):
            self.assertEqual(self.bridge.run(self.req).status, "AMBIGUOUS")
        fresh = CanaryBridge(self.dispatcher, "fixture-bridge", clock=lambda: self.now[0])
        with patch.object(self.dispatcher, "dispatch") as call:
            self.assertEqual(fresh.run(self.req).status, "AMBIGUOUS")
            new_req = replace(self.req, dispatch_id=str(uuid.uuid4()), idempotency_key="key-2")
            self.assertEqual(fresh.run(new_req).reason, "AMBIGUOUS_SESSION_QUARANTINED")
            call.assert_not_called()
        self.assertEqual(self.harness.invoke("session_close", {})["reason"], "HOST_QUARANTINED")
        self.harness.issue_grant(20)
        self.assertEqual(self.harness.invoke("session_open", {})["reason"], "HOST_QUARANTINED")

    def test_missing_journal_denies_effect(self):
        self.path.unlink()
        with patch.object(self.dispatcher, "dispatch") as call:
            self.assertEqual(self.bridge.run(self.req).reason, "HOST_JOURNAL_UNAVAILABLE")
            call.assert_not_called()
        self.assertFalse(self.path.exists())

    def test_failed_finalize_leaves_durable_uncertainty(self):
        from host_session_journal import HostJournalError
        journal = self.harness._probe._host_journal
        with patch.object(journal, "finalize_canary", side_effect=HostJournalError):
            self.assertEqual(self.bridge.run(self.req).status, "AMBIGUOUS")
        fresh = CanaryBridge(self.dispatcher, "fixture-bridge", clock=lambda: self.now[0])
        with patch.object(self.dispatcher, "dispatch") as call:
            self.assertEqual(fresh.run(self.req).status, "AMBIGUOUS")
            call.assert_not_called()

    def test_expiry_after_durable_reservation_never_executes(self):
        journal = self.harness._probe._host_journal
        original = journal.reserve_canary

        def delayed(*args, **kwargs):
            result = original(*args, **kwargs)
            self.now[0] = 2010
            return result

        with patch.object(journal, "reserve_canary", side_effect=delayed):
            with patch.object(self.dispatcher, "dispatch") as call:
                self.assertEqual(self.bridge.run(self.req).status, "AMBIGUOUS")
                call.assert_not_called()
        self.now[0] = 2000
        fresh = CanaryBridge(self.dispatcher, "fixture-bridge", clock=lambda: self.now[0])
        self.assertEqual(fresh.run(self.req).status, "AMBIGUOUS")

    def _receipt_rows(self):
        import sqlite3
        from contextlib import closing
        from host_session_journal import HostSessionJournal

        # Reopen the actual disposable SQLite journal, not a mock ledger.
        HostSessionJournal(self.path)
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute(
                "SELECT dispatch_id,state FROM canary_receipts ORDER BY dispatch_id"
            ).fetchall()

    def _advance_time_at_journal_begin(self, req, new_time=2020):
        journal = self.harness._probe._host_journal
        original = journal._connect
        now = self.now

        class DelayedConnection:
            def __init__(self, connection):
                self.connection = connection

            def execute(self, sql, *args):
                result = self.connection.execute(sql, *args)
                # Simulate time elapsed acquiring the real writer transaction.
                if sql == "BEGIN IMMEDIATE":
                    now[0] = new_time
                return result

            def __getattr__(self, name):
                return getattr(self.connection, name)

        with patch.object(journal, "_connect", side_effect=lambda: DelayedConnection(original())):
            with patch.object(self.dispatcher, "dispatch") as call:
                result = self.bridge.run(req)
                call.assert_not_called()
        return result

    def test_request_expiry_during_journal_wait_refuses_new_without_reservation(self):
        result = self._advance_time_at_journal_begin(self.req, new_time=2010)
        self.assertEqual((result.status, result.reason),
                         ("STALE", "REQUEST_EXPIRED_OR_NOT_YET_VALID"))
        self.assertEqual(self._receipt_rows(), [])

    def test_grant_expiry_during_journal_wait_refuses_new_without_reservation(self):
        req = replace(self.req, expires_at=2030)
        result = self._advance_time_at_journal_begin(req)
        self.assertEqual((result.status, result.reason), ("BLOCKED", "SESSION_UNAVAILABLE"))
        self.assertEqual(self._receipt_rows(), [])

    def test_grant_expiry_during_journal_wait_refuses_cached_success(self):
        req = replace(self.req, expires_at=2030)
        self.assertEqual(self.bridge.run(req).status, "PASS")
        result = self._advance_time_at_journal_begin(req)
        self.assertEqual((result.status, result.reason), ("BLOCKED", "SESSION_UNAVAILABLE"))
        self.assertEqual(result.output, "")
        self.assertEqual(self._receipt_rows(), [(req.dispatch_id, "PASS")])

    def test_grant_expiry_after_new_reservation_preserves_quarantine(self):
        req = replace(self.req, expires_at=2030)
        journal = self.harness._probe._host_journal
        original = journal.reserve_canary

        def delayed(*args, **kwargs):
            result = original(*args, **kwargs)
            self.now[0] = 2020
            return result

        with patch.object(journal, "reserve_canary", side_effect=delayed):
            with patch.object(self.dispatcher, "dispatch") as call:
                self.assertEqual(self.bridge.run(req).status, "AMBIGUOUS")
                call.assert_not_called()
        self.assertEqual(self._receipt_rows(), [(req.dispatch_id, "RESERVED")])

    def test_full_command_budget_blocks_new_but_keeps_live_replay(self):
        from session import MAX_COMMANDS

        first = self.bridge.run(self.req)
        self.assertEqual(first.status, "PASS")
        self.assertEqual(self.harness.invoke("fs_write", {
            "command_id": str(uuid.uuid4()), "name": "budget.txt", "value": "fixture"
        })["state"], "LOCAL_USER_MODE_PROOF")
        for _ in range(MAX_COMMANDS - 2):
            self.assertEqual(self.harness.invoke("fs_read", {
                "command_id": str(uuid.uuid4()), "name": "budget.txt"
            })["state"], "LOCAL_USER_MODE_PROOF")
        new = replace(self.req, dispatch_id=str(uuid.uuid4()), idempotency_key="key-2")
        with patch.object(self.dispatcher, "dispatch") as call:
            result = self.bridge.run(new)
            self.assertEqual((result.status, result.reason), ("BLOCKED", "COMMAND_BUDGET_EXHAUSTED"))
            self.assertEqual(self.bridge.run(self.req), first)
            call.assert_not_called()
        self.assertEqual(self._receipt_rows(), [(self.req.dispatch_id, "PASS")])
        sid = self.dispatcher.session_id
        self.assertEqual(self.harness.invoke("session_close", {})["state"], "REVOKED")
        self.assertEqual(self.harness._probe._host_journal.status(sid)["state"], "REVOKED_VERIFIED")

    def test_existing_nonjournal_file_command_id_does_not_reserve(self):
        (self.path.parent / "fixture.txt").write_text("fixture", encoding="utf-8")
        self.assertEqual(self.harness.invoke("fs_read", {
            "command_id": self.req.dispatch_id, "name": "fixture.txt"
        })["state"], "LOCAL_USER_MODE_PROOF")
        self._assert_existing_command_refused_without_reservation()

    def test_existing_nonjournal_fixed_command_id_does_not_reserve(self):
        self.assertEqual(self.harness.invoke("run_fixed_canary", {
            "command_id": self.req.dispatch_id
        })["state"], "LOCAL_USER_MODE_PROOF")
        self._assert_existing_command_refused_without_reservation()

    def _assert_existing_command_refused_without_reservation(self):
        with patch.object(self.dispatcher, "dispatch") as call:
            result = self.bridge.run(self.req)
            self.assertEqual((result.status, result.reason), ("BLOCKED", "COMMAND_ID_CONFLICT"))
            call.assert_not_called()
        self.assertEqual(self._receipt_rows(), [])
        sid = self.dispatcher.session_id
        self.assertEqual(self.harness.invoke("session_close", {})["state"], "REVOKED")
        self.assertEqual(self.harness._probe._host_journal.status(sid)["state"], "REVOKED_VERIFIED")

    def test_close(self):
        self.bridge.close()
        with patch.object(self.dispatcher, "dispatch") as call:
            self.assertEqual(self.bridge.run(self.req).status, "BLOCKED")
            call.assert_not_called()

    def test_v1_journal_is_refused_without_mutation(self):
        import os
        import sqlite3
        from contextlib import closing
        from host_session_journal import HostJournalError, HostSessionJournal

        legacy = self.path.parent / "legacy.db"
        with closing(sqlite3.connect(legacy)) as db:
            db.execute("CREATE TABLE sessions (session_id TEXT PRIMARY KEY, grant_digest TEXT, state TEXT)")
            db.execute("PRAGMA user_version=1")
            db.commit()
        if os.name == "posix":
            legacy.chmod(0o600)
        before = legacy.read_bytes()
        with self.assertRaises(HostJournalError):
            HostSessionJournal(legacy)
        self.assertEqual(legacy.read_bytes(), before)

    def test_process_exit_at_three_effect_boundaries_leaves_host_quarantined(self):
        import sqlite3
        import subprocess
        import sys
        from contextlib import closing
        from host_session_journal import HostSessionJournal
        from session import SessionRefused

        # Fixed, harmless child script; all state is confined to the fixture.
        # No real host identity or privilege is used. The exit code witnesses
        # which stage of the actual adapter path the child reached.
        script = """
import os, sys, uuid
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from local_tool_loopback_harness import LocalToolLoopbackHarness
from commander_bridge_canary import CanaryBridge, Request, OPERATION
from session import OwnerPolicy
root, stage = Path(sys.argv[1]), sys.argv[2]
h = LocalToolLoopbackHarness(Ed25519PrivateKey.generate(),
    OwnerPolicy("fixture-policy", "fixture-operator", "fixture-host", "MAINTAIN", 30),
    root, clock=lambda: 2000, use_host_journal=True, journal_path=root / "crash.db")
h.issue_grant(20)
assert h.invoke("session_open", {})["state"] == "SESSION_OPEN"
d = h._dispatcher
j = h._probe._host_journal
b = CanaryBridge(d, "fixture-bridge", clock=lambda: 2000)
q = Request("1.0", str(uuid.uuid4()), "fixture-bridge", OPERATION,
            2000, 2010, "key-1", "corr-1", {})
if stage == "reserved":
    d.dispatch = lambda *args: os._exit(31)
else:
    original = j.finalize_canary
    def finish(*args):
        if stage == "finalized":
            original(*args)
            os._exit(33)
        os._exit(32)
    j.finalize_canary = finish
b.run(q)
os._exit(99)
"""
        for stage, code, expected in (("reserved", 31, "RESERVED"),
                                      ("effect", 32, "RESERVED"),
                                      ("finalized", 33, "PASS")):
            with self.subTest(stage=stage):
                root = self.path.parent / stage
                root.mkdir(mode=0o700)
                child = subprocess.run(
                    [sys.executable, "-c", script, str(root), stage],
                    cwd=Path(__file__).resolve().parent, capture_output=True,
                    timeout=20, check=False)
                self.assertEqual(child.returncode, code, child.stderr.decode(errors="replace"))
                path = root / "crash.db"
                journal = HostSessionJournal(path)
                with closing(sqlite3.connect(path)) as db:
                    sid, state = db.execute(
                        "SELECT session_id,state FROM canary_receipts").fetchone()
                self.assertEqual(state, expected)
                self.assertEqual(journal.status()["state"], "HOST_QUARANTINED")
                for attempt in (sid, str(uuid.uuid4())):
                    with self.assertRaises(SessionRefused):
                        journal.reserve(attempt, "synthetic-test-only")

    def test_negative_control_restored_snapshot_loses_reservation(self):
        # This is a deliberate negative control: a copied old local file
        # can lose evidence. PASS here proves the limitation, NOT safety.
        import os
        from host_session_journal import HostSessionJournal
        old = self.path.read_bytes()
        with patch.object(self.dispatcher, "dispatch", side_effect=RuntimeError):
            self.assertEqual(self.bridge.run(self.req).status, "AMBIGUOUS")
        journal = HostSessionJournal(self.path)
        self.assertEqual(journal.status()["state"], "HOST_QUARANTINED")
        self.path.write_bytes(old)
        restored = HostSessionJournal(self.path)
        sid = self.dispatcher.session_id
        # No effect is run; this shows that the restored file can admit a
        # new reservation in the still-open synthetic session.
        self.assertEqual(restored.reserve_canary(
            sid, self.req.dispatch_id, self.req.idempotency_key, "a" * 64,
            admit_new=lambda: None), "NEW")
