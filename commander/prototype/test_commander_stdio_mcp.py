"""Actual subprocess stdio framing and bounded fixture tests (no remote/admin)."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

from commander_stdio_mcp import VERSION, STATUS, CANARY, MAX_LINE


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

    def test_oversize_closes_without_effect(self):
        responses = self.exchange([INIT, READY], True, b"x" * (MAX_LINE + 1) + b"\n")
        self.assertEqual(len(responses), 1)

    def test_legacy_discovery_fallback(self):
        probe, init, listing = self.exchange([request(0, "server/discover"), INIT, READY,
                                              request(2, "tools/list")])
        self.assertEqual(probe["error"]["code"], -32601)
        self.assertEqual(init["result"]["protocolVersion"], VERSION)
        self.assertEqual(listing["result"]["tools"][0]["name"], STATUS)

    def test_partial_startup_failure_disposes_immediately(self):
        from commander_stdio_mcp import LocalFixture
        from unittest.mock import patch
        from local_tool_loopback_harness import LocalToolLoopbackHarness
        for stage in ("constructor", "grant", "open", "bridge"):
            with self.subTest(stage=stage):
                fixture = LocalFixture(True)
                with patch("commander_stdio_mcp.tempfile.TemporaryDirectory",
                           wraps=__import__("tempfile").TemporaryDirectory) as temp:
                    if stage == "constructor":
                        target, attr = __import__("local_tool_loopback_harness"), "LocalToolLoopbackHarness"
                    elif stage == "grant":
                        target, attr = LocalToolLoopbackHarness, "issue_grant"
                    elif stage == "open":
                        target, attr = LocalToolLoopbackHarness, "invoke"
                    else:
                        target, attr = __import__("commander_bridge_canary"), "CanaryBridge"
                    with patch.object(target, attr, side_effect=RuntimeError("synthetic fault")):
                        # An invoke fault can affect cleanup too; test refusal
                        # separately below. Cleanup exceptions are not hidden.
                        if stage == "open":
                            with self.assertRaises(RuntimeError):
                                fixture.canary()
                        else:
                            self.assertEqual(fixture.canary()["status"], "BLOCKED")
                    self.assertEqual(temp.call_count, 1)
                self.assertIsNone(fixture._temp)
                self.assertIsNone(fixture._bridge)
                self.assertTrue(fixture._closed)
                fixture.close()
                self.assertIsNone(fixture._harness)
                self.assertEqual(fixture.canary()["status"], "BLOCKED")

    def test_refused_session_closes_before_return(self):
        from commander_stdio_mcp import LocalFixture
        from local_tool_loopback_harness import LocalToolLoopbackHarness
        from unittest.mock import patch
        fixture = LocalFixture(True)
        with patch.object(LocalToolLoopbackHarness, "invoke", return_value={"state": "TOOL_REFUSED"}) as invoke:
            self.assertEqual(fixture.canary()["reason"], "FIXTURE_SESSION_UNAVAILABLE")
            self.assertEqual([c.args[0] for c in invoke.call_args_list], ["session_open", "session_close"])
        self.assertIsNone(fixture._temp)
        self.assertIsNone(fixture._harness)
        self.assertTrue(fixture._closed)
        fixture.close()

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
