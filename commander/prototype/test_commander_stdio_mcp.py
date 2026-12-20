"""Actual subprocess stdio framing and bounded fixture tests (no remote/admin)."""
from contextlib import closing
from io import BytesIO
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import unittest
import uuid
from unittest.mock import patch

from commander_stdio_mcp import VERSION, STATUS, CANARY, MAX_LINE, LocalFixture, serve
from host_session_journal import HostJournalError, HostSessionJournal
from session import SessionRefused


def request(rid, method, params=None):
    result = {"jsonrpc": "2.0", "method": method, "id": rid}
    if params is not None:
        result["params"] = params
    return result


INIT = request(1, "initialize", {"protocolVersion": VERSION, "capabilities": {},
                                "clientInfo": {"name": "fixture-test", "version": "1"}})
READY = {"jsonrpc": "2.0", "method": "notifications/initialized"}


def call(rid, name, args=None):
    return request(rid, "tools/call", {"name": name, "arguments": {} if args is None else args})


class StdioFixtureTests(unittest.TestCase):
    def exchange(self, messages, enabled=False, suffix=b""):
        root = Path(__file__).resolve().parent
        cmd = [sys.executable, str(root / "commander_stdio_mcp.py")]
        if enabled:
            cmd.append("--synthetic-canary")
        payload = b"".join(json.dumps(item).encode("utf-8") + b"\n" for item in messages) + suffix
        completed = subprocess.run(cmd, input=payload, capture_output=True, cwd=root,
                                   timeout=20, check=False)
        self.assertEqual(completed.returncode, 0, completed.stderr.decode(errors="replace"))
        return [json.loads(line) for line in completed.stdout.splitlines()]

    def value(self, response):
        return json.loads(response["result"]["content"][0]["text"])

    def test_default_status_only(self):
        init, listing, status, denied = self.exchange(
            [INIT, READY, request(2, "tools/list"), call(3, STATUS), call(4, CANARY)])
        self.assertEqual(init["result"]["protocolVersion"], VERSION)
        self.assertEqual([t["name"] for t in listing["result"]["tools"]], [STATUS])
        self.assertEqual(self.value(status), {"scope": "LOCAL_SYNTHETIC_ONLY",
                                              "canary_enabled": False, "remote": False, "privileged": False})
        self.assertEqual(denied["error"]["code"], -32602)

    def test_inert_progress_metadata(self):
        messages = [INIT, READY]
        for meta in ({}, {"progressToken": "sdk"}, {"progressToken": 7}):
            messages.extend([request(len(messages), "tools/list", {"_meta": meta}),
                             request(len(messages) + 1, "tools/call", {"name": STATUS, "arguments": {}, "_meta": meta})])
        responses = self.exchange(messages)[1:]
        self.assertEqual(len(responses), 6)
        for listing, status in zip(responses[::2], responses[1::2]):
            self.assertEqual([t["name"] for t in listing["result"]["tools"]], [STATUS])
            self.assertFalse(self.value(status)["privileged"])
            self.assertFalse(self.value(status)["remote"])

    def test_progress_metadata_cannot_widen_scope(self):
        invalid = (None, [], {"progressToken": True}, {"progressToken": 1.5},
                   {"progressToken": []}, {"trace": "x"}, {"related-task": "x"})
        params = [{"name": STATUS, "_meta": meta} for meta in invalid]
        params.extend([{"name": STATUS, "arguments": {"host": "untrusted"}, "_meta": {}},
                       {"name": STATUS, "task": {}, "_meta": {}},
                       {"name": CANARY, "_meta": {"progressToken": 1}}])
        messages = [INIT, READY] + [request(i + 2, "tools/call", p) for i, p in enumerate(params)]
        messages += [request(20, "tools/list", {"cursor": "x", "_meta": {}}), call(21, STATUS)]
        responses = self.exchange(messages)[1:]
        self.assertEqual(len(responses), 12)
        self.assertTrue(all(r["error"]["code"] == -32602 for r in responses[:-1]))
        self.assertFalse(self.value(responses[-1])["canary_enabled"])

    def test_codex_thread_metadata_inert_and_call_only(self):
        tid = "abcdef00-0000-4000-8000-000000000001"
        valid = {"threadId": tid, "progressToken": 1}
        messages = [INIT, READY, request(2, "tools/call", {"name": STATUS, "_meta": valid}),
                    request(3, "tools/list", {"_meta": valid})]
        invalid = (True, None, 1, [], "", "bad", tid.upper(), tid.replace("-", ""), tid + " ")
        messages.extend(request(i + 4, "tools/call", {"name": STATUS, "_meta": {"threadId": value}})
                        for i, value in enumerate(invalid))
        messages.extend([request(20, "tools/call", {"name": STATUS, "_meta": dict(valid, unknown="x")}),
                         request(21, "tools/call", {"name": STATUS, "arguments": {"host": "untrusted"}, "_meta": valid}),
                         request(22, "tools/call", {"name": CANARY, "_meta": valid}),
                         request(23, "tools/call", {"name": STATUS, "task": {}, "_meta": valid}),
                         request(24, "tools/call", {"name": STATUS, "_meta": {"threadId": tid}})])
        responses = self.exchange(messages)[1:]
        self.assertEqual(len(responses), 16)
        for response in (responses[0], responses[-1]):
            self.assertEqual(self.value(response), {"scope": "LOCAL_SYNTHETIC_ONLY",
                                                   "canary_enabled": False, "remote": False, "privileged": False})
            self.assertNotIn(tid, json.dumps(response))
        self.assertTrue(all(r["error"]["code"] == -32602 for r in responses[1:-1]))

    def test_actual_fixed_canary_and_exact_replay(self):
        _, listing, first, second = self.exchange(
            [INIT, READY, request(2, "tools/list"), call(3, CANARY), call(4, CANARY)], True)
        self.assertEqual([t["name"] for t in listing["result"]["tools"]], [STATUS, CANARY])
        receipt = self.value(first)
        self.assertEqual((receipt["status"], receipt["output"]), ("PASS", "LDW_LOCAL_PROCESS_PROOF"))
        self.assertEqual(self.value(second), receipt)

    def test_before_handshake_denied(self):
        responses = self.exchange([call(1, CANARY), INIT, call(2, CANARY)], True)
        self.assertEqual(responses[0]["error"]["code"], -32000)
        self.assertEqual(responses[2]["error"]["code"], -32000)

    def test_model_arguments_rejected(self):
        _, *responses = self.exchange([INIT, READY, call(2, CANARY, {"command": "untrusted"}),
                                      call(3, STATUS, {"host": "untrusted"}),
                                      call(4, "shell.run")], True)
        self.assertTrue(all(r["error"]["code"] == -32602 for r in responses))

    def test_discovery_does_not_execute(self):
        _, listing, status = self.exchange([INIT, READY, request(2, "tools/list"), call(3, STATUS)], True)
        self.assertEqual(len(listing["result"]["tools"]), 2)
        self.assertNotIn("dispatch_id", self.value(status))
        # Stronger in-process observation: listing/status never invokes fixture effect.
        from commander_stdio_mcp import Protocol, LocalFixture
        from unittest.mock import patch
        fixture = LocalFixture(True)
        protocol = Protocol(fixture)
        with patch.object(fixture, "canary") as effect:
            for message in [INIT, READY, request(2, "tools/list"), call(3, STATUS)]:
                protocol.handle(message)
            effect.assert_not_called()
        self.assertIsNone(fixture._temp)

    def test_duplicate_json_key_rejected(self):
        response, = self.exchange([], suffix=b'{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}\n')
        self.assertEqual(response["error"]["code"], -32700)

    def test_status_only_parse_errors_recover(self):
        # Malformed data must not change the default, inert status surface.
        frames = (
            b'{"jsonrpc":"2.0","id":NaN,"method":"ping"}\n',
            b'{"jsonrpc":"2.0","id":Infinity,"method":"ping"}\n',
            b'{"jsonrpc":"2.0","id":-Infinity,"method":"ping"}\n',
            b'{"jsonrpc":"2.0","id":2,"method":"\xff"}\n',
        )
        valid = json.dumps(call(9, STATUS)).encode("utf-8") + b"\n"
        for frame in frames:
            with self.subTest(frame=frame):
                init, error, status = self.exchange(
                    [INIT, READY], suffix=frame + valid)
                self.assertEqual(init["result"]["protocolVersion"], VERSION)
                self.assertEqual(error["error"]["code"], -32700)
                self.assertIsNone(error["id"])
                self.assertEqual(status["id"], 9)
                self.assertEqual(self.value(status), {
                    "scope": "LOCAL_SYNTHETIC_ONLY",
                    "canary_enabled": False, "remote": False, "privileged": False})

    def test_status_only_incomplete_frame_stops(self):
        # An unterminated final frame is not a complete protocol message.
        incomplete = json.dumps(call(9, STATUS)).encode("utf-8")
        init, = self.exchange([INIT, READY], suffix=incomplete)
        self.assertEqual(init["result"]["protocolVersion"], VERSION)

    def test_status_only_request_id_validation(self):
        # The local status response must preserve valid correlation IDs.
        valid_ids = (0, 2**53-1, -(2**53-1), "", "x" * 128)
        invalid_ids = (True, None, 1.5, 2**53, -(2**53), "x" * 129, [], {})
        for rid in valid_ids:
            with self.subTest(valid_id=rid):
                _, response = self.exchange([INIT, READY, call(rid, STATUS)])
                self.assertEqual(response["id"], rid)
                self.assertEqual(self.value(response), {
                    "scope": "LOCAL_SYNTHETIC_ONLY",
                    "canary_enabled": False, "remote": False, "privileged": False})
        for rid in invalid_ids:
            with self.subTest(invalid_id=rid):
                _, error, status = self.exchange(
                    [INIT, READY, call(rid, STATUS), call(9, STATUS)])
                self.assertEqual(error["error"]["code"], -32600)
                self.assertIsNone(error["id"])
                self.assertEqual(status["id"], 9)
                self.assertFalse(self.value(status)["remote"])

    def test_status_only_unknown_envelope_key_refused(self):
        message = call(8, STATUS)
        message["unexpected"] = "synthetic"
        _, error, status = self.exchange([INIT, READY, message, call(9, STATUS)])
        self.assertEqual(error["error"]["code"], -32600)
        self.assertIsNone(error["id"])
        self.assertEqual(status["id"], 9)
        self.assertEqual(self.value(status), {
            "scope": "LOCAL_SYNTHETIC_ONLY",
            "canary_enabled": False, "remote": False, "privileged": False})

    def test_oversize_closes_without_effect(self):
        responses = self.exchange([INIT, READY], True, b"x" * (MAX_LINE + 1) + b"\n")
        self.assertEqual(len(responses), 1)

    def test_legacy_discovery_fallback(self):
        probe, init, listing = self.exchange([request(0, "server/discover"), INIT, READY,
                                              request(2, "tools/list")])
        self.assertEqual(probe["error"]["code"], -32601)
        self.assertEqual(init["result"]["protocolVersion"], VERSION)
        self.assertEqual(listing["result"]["tools"][0]["name"], STATUS)

    def test_partial_startup_failure_before_open_disposes_immediately(self):
        from commander_stdio_mcp import LocalFixture
        from unittest.mock import patch
        from local_tool_loopback_harness import LocalToolLoopbackHarness
        for stage in ("constructor", "grant"):
            with self.subTest(stage=stage):
                fixture = LocalFixture(True)
                if stage == "constructor":
                    target, attr = __import__("local_tool_loopback_harness"), "LocalToolLoopbackHarness"
                else:
                    target, attr = LocalToolLoopbackHarness, "issue_grant"
                with patch.object(target, attr, side_effect=RuntimeError("synthetic fault")):
                    self.assertEqual(fixture.canary()["status"], "BLOCKED")
                self.assertIsNone(fixture._temp)
                self.assertIsNone(fixture._bridge)
                self.assertIsNone(fixture._harness)
                self.assertTrue(fixture._closed)
                fixture.close()
                self.assertEqual(fixture.canary()["status"], "BLOCKED")

    def test_bridge_startup_fault_closes_actual_session(self):
        from commander_stdio_mcp import LocalFixture
        from unittest.mock import patch
        fixture = LocalFixture(True)
        with patch("commander_bridge_canary.CanaryBridge", side_effect=RuntimeError("synthetic fault")):
            self.assertEqual(fixture.canary()["status"], "BLOCKED")
        self.assertIsNone(fixture._temp)
        self.assertIsNone(fixture._harness)
        self.assertTrue(fixture._closed)

    def test_unconfirmed_open_fails_closed_without_claiming_cleanup(self):
        from commander_stdio_mcp import LocalFixture
        from local_tool_loopback_harness import LocalToolLoopbackHarness
        from unittest.mock import patch
        for response in ({"state": "TOOL_REFUSED"}, RuntimeError("synthetic fault")):
            with self.subTest(response=type(response).__name__):
                fixture = LocalFixture(True)
                try:
                    with patch.object(LocalToolLoopbackHarness, "invoke", side_effect=[response]) as invoke:
                        with self.assertRaisesRegex(RuntimeError, "FIXTURE_CLOSE_UNCONFIRMED"):
                            fixture.canary()
                        self.assertEqual(invoke.call_count, 1)
                    self.assertIsNotNone(fixture._temp)
                    self.assertIsNotNone(fixture._harness)
                    self.assertTrue(fixture._closed)
                    with self.assertRaisesRegex(RuntimeError, "FIXTURE_CLOSE_UNCONFIRMED"):
                        fixture.close()
                    self.assertEqual(fixture.canary()["reason"], "CANARY_DISABLED")
                finally:
                    if fixture._temp is not None:
                        fixture._temp.cleanup()

    def test_close_refusal_retains_journal_until_exact_revocation(self):
        from commander_stdio_mcp import LocalFixture
        from unittest.mock import patch
        fixture = LocalFixture(True)
        self.assertEqual(fixture.canary()["status"], "PASS")
        harness, temp = fixture._harness, fixture._temp
        sid = harness._dispatcher.session_id
        try:
            with patch.object(harness, "invoke", return_value={"state": "TOOL_REFUSED", "reason": "INTERNAL_TRANSPORT_FAULT"}) as invoke:
                with self.assertRaisesRegex(RuntimeError, "FIXTURE_CLOSE_UNCONFIRMED"):
                    fixture.close()
                invoke.assert_called_once_with("session_close", {"session_id": sid})
            self.assertIs(fixture._harness, harness)
            self.assertIs(fixture._temp, temp)
            self.assertTrue((Path(temp.name) / "host.db").is_file())
            self.assertEqual(fixture.canary()["reason"], "CANARY_DISABLED")
            fixture.close()
            self.assertIsNone(harness._dispatcher.session_id)
            self.assertIsNone(fixture._harness)
            self.assertIsNone(fixture._temp)
            self.assertFalse(Path(temp.name).exists())
        finally:
            if fixture._temp is not None:
                fixture._temp.cleanup()

    def test_close_exception_wrong_id_and_false_positive_retain_resources(self):
        from commander_stdio_mcp import LocalFixture
        from unittest.mock import patch
        fixture = LocalFixture(True)
        self.assertEqual(fixture.canary()["status"], "PASS")
        harness, temp = fixture._harness, fixture._temp
        sid = harness._dispatcher.session_id
        try:
            for response in (RuntimeError("synthetic fault"),
                             {"state": "REVOKED", "session_id": "wrong"},
                             {"state": "REVOKED", "session_id": sid}):
                with self.subTest(response=type(response).__name__):
                    with patch.object(harness, "invoke", side_effect=[response]):
                        with self.assertRaisesRegex(RuntimeError, "FIXTURE_CLOSE_UNCONFIRMED"):
                            fixture.close()
                    self.assertIs(fixture._harness, harness)
                    self.assertIs(fixture._temp, temp)
                    self.assertTrue((Path(temp.name) / "host.db").is_file())
            fixture.close()
            self.assertIsNone(fixture._temp)
            self.assertIsNone(harness._dispatcher.session_id)
        finally:
            if fixture._temp is not None:
                fixture._temp.cleanup()

    def _expire_fixture_grant(self, fixture):
        grant = fixture._harness._probe._decode(fixture._harness._issued_grant)
        clock = lambda: float(grant["expires"])
        fixture._harness._clock = clock
        fixture._harness._probe._clock = clock
        fixture._harness._issuer._clock = clock
        return grant

    def _journal_receipt_states(self, temp):
        path = Path(temp.name) / "host.db"
        with closing(sqlite3.connect(path)) as db:
            return [row[0] for row in db.execute("SELECT state FROM canary_receipts")]

    def _serve_canary_then_expire_at_eof(self, fixture, captured=None):
        if captured is None:
            captured = {}
        test = self

        class EofAfterExpiry:
            def __init__(self, payload):
                self._raw = BytesIO(payload)
                self._expired = False

            def readline(self, size=-1):
                line = self._raw.readline(size)
                if not line and not self._expired:
                    captured["harness"] = fixture._harness
                    captured["temp"] = fixture._temp
                    test._expire_fixture_grant(fixture)
                    self._expired = True
                return line

        payload = b"".join(json.dumps(item).encode("utf-8") + b"\n" for item in
                           [INIT, READY, call(2, CANARY)])
        sink = BytesIO()
        try:
            serve(EofAfterExpiry(payload), sink, fixture)
        finally:
            captured["responses"] = [json.loads(line) for line in sink.getvalue().splitlines()]
        return captured

    def test_expired_settled_session_closes_cleanly_on_eof(self):
        fixture = LocalFixture(True)
        captured = self._serve_canary_then_expire_at_eof(fixture)
        receipt = self.value(captured["responses"][-1])
        self.assertEqual((receipt["status"], receipt["output"]), ("PASS", "LDW_LOCAL_PROCESS_PROOF"))
        self.assertTrue(fixture._closed)
        self.assertIsNone(fixture._temp)
        self.assertIsNone(fixture._harness)
        self.assertIsNone(fixture._bridge)
        self.assertFalse(Path(captured["temp"].name).exists())
        self.assertIsNone(captured["harness"]._dispatcher.session_id)

    def test_expired_reserved_journal_still_fails_closed_on_eof(self):
        fixture = LocalFixture(True)
        try:
            captured = {}
            with patch.object(HostSessionJournal, "finalize_canary",
                              side_effect=HostJournalError("synthetic fault")):
                with self.assertRaisesRegex(RuntimeError, "FIXTURE_CLOSE_UNCONFIRMED"):
                    self._serve_canary_then_expire_at_eof(fixture, captured)
            harness, temp = fixture._harness, fixture._temp
            sid = harness._dispatcher.session_id
            receipt = self.value(captured["responses"][-1])
            self.assertEqual(receipt["status"], "AMBIGUOUS")
            self.assertIs(fixture._harness, harness)
            self.assertIs(fixture._temp, temp)
            self.assertTrue((Path(temp.name) / "host.db").is_file())
            self.assertEqual(self._journal_receipt_states(temp), ["RESERVED"])
            self.assertEqual(harness._probe._host_journal.status(sid)["state"], "OPEN")
            self.assertTrue(harness._probe._host_journal.reserved_canary_present(sid))
            self.assertEqual(fixture.canary()["reason"], "CANARY_DISABLED")
        finally:
            if fixture._temp is not None:
                fixture._temp.cleanup()

    def test_expired_teardown_does_not_restore_authority_or_reopen(self):
        fixture = LocalFixture(True)
        self.assertEqual(fixture.canary()["status"], "PASS")
        harness = fixture._harness
        temp = fixture._temp
        sid = harness._dispatcher.session_id
        grant_token = harness._issued_grant
        self._expire_fixture_grant(fixture)
        self.assertEqual(harness._probe._host_journal.status(sid)["state"], "OPEN")
        self.assertFalse(harness._probe._host_journal.reserved_canary_present(sid))
        self.assertEqual(self._journal_receipt_states(temp), ["PASS"])
        fixture.close()
        self.assertIsNone(fixture._harness)
        self.assertIsNone(fixture._temp)
        self.assertFalse(Path(temp.name).exists())
        self.assertEqual(fixture.canary()["reason"], "CANARY_DISABLED")
        self.assertIsNone(harness._dispatcher.session_id)
        self.assertEqual(harness.invoke("session_open", {})["reason"], "EXPIRED_OR_NOT_YET_VALID")
        self.assertEqual(harness.invoke("run_fixed_canary", {"command_id": str(uuid.uuid4())})["reason"],
                         "SESSION_NOT_OPEN")
        with self.assertRaises(SessionRefused) as refused:
            harness._probe.execute(grant_token, "fixture-operator", str(uuid.uuid4()), "fixed_process")
        self.assertEqual(refused.exception.reason, "EXPIRED_OR_NOT_YET_VALID")
        self.assertNotIn(sid, harness._probe._active)
        self.assertIn(sid, harness._probe._revoked)

    def test_bridge_cleanup_fault_preserves_dependency_order(self):
        from commander_stdio_mcp import LocalFixture
        from unittest.mock import patch
        fixture = LocalFixture(True)
        self.assertEqual(fixture.canary()["status"], "PASS")
        harness, bridge, temp = fixture._harness, fixture._bridge, fixture._temp
        try:
            with patch.object(bridge, "close", side_effect=RuntimeError("synthetic fault")):
                with patch.object(harness, "invoke") as invoke:
                    with self.assertRaises(RuntimeError):
                        fixture.close()
                    invoke.assert_not_called()
            self.assertIs(fixture._bridge, bridge)
            self.assertIs(fixture._harness, harness)
            self.assertIs(fixture._temp, temp)
            self.assertEqual(fixture.canary()["reason"], "CANARY_DISABLED")
            fixture.close()
            self.assertIsNone(fixture._temp)
        finally:
            if fixture._temp is not None:
                fixture._temp.cleanup()

    def test_message_budget_closes_stream(self):
        from commander_stdio_mcp import LocalFixture, serve
        from io import BytesIO
        from unittest.mock import patch
        fixture = LocalFixture()
        raw = (json.dumps(request(1, "ping")) + "\n").encode("utf-8")
        sink = BytesIO()
        with patch("commander_stdio_mcp.MAX_MESSAGES", 3):
            serve(BytesIO(raw * 4), sink, fixture)
        self.assertEqual(len(sink.getvalue().splitlines()), 3)
        self.assertTrue(fixture._closed)
