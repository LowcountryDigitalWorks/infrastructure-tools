"""Regression coverage for isolated DeskPilot target probe failures."""

from __future__ import annotations

from deskpilot_hub import __version__
from deskpilot_hub.mcp_protocol import McpDispatcher


class _Target:
    def __init__(self, name: str, enabled: bool = True):
        self.name = name
        self.enabled = enabled
        self.tailscale_host = name
        self.capabilities = ("health", "typed_tools")

    def public_view(self, *, reachable=None, health=None):
        view = {"name": self.name, "enabled": self.enabled}
        if reachable is not None:
            view["reachable"] = reachable
        if health is not None:
            view["health"] = health
        return view


class _Registry:
    def __init__(self, targets):
        self._targets = {target.name: target for target in targets}

    def list_targets(self):
        return list(self._targets.values())

    def get(self, name):
        return self._targets[name]


class _Audit:
    def __init__(self):
        self.events = []

    def write(self, event, **fields):
        self.events.append((event, fields))


def _dispatcher(targets):
    return McpDispatcher(_Registry(targets), _Audit())


def test_list_targets_isolates_unexpected_probe_failure(monkeypatch):
    good = _Target("good-host")
    bad = _Target("bad-host")

    def fake_probe(target, last_seen=None):
        if target.name == "bad-host":
            raise RuntimeError("synthetic probe failure")
        return {"status": "ok", "reachable": True, "latency_ms": 1}

    monkeypatch.setattr("deskpilot_hub.mcp_protocol.probe_health", fake_probe)
    payload = _dispatcher([good, bad])._invoke("deskpilot_list_targets", {})
    by_name = {item["name"]: item for item in payload["targets"]}
    assert by_name["good-host"]["reachable"] is True
    failed = by_name["bad-host"]
    assert failed["reachable"] is False
    assert failed["health"]["error"] == "TARGET_PROBE_ERROR"
    assert failed["health"]["correlation_id"]
    assert failed["health"]["hub_version"] == __version__
    assert "Other targets are unaffected" in failed["health"]["message"]
    assert payload["hub_version"] == __version__


def test_target_health_offline_includes_correlation_and_version(monkeypatch):
    target = _Target("offline-host")

    def fake_probe(target, last_seen=None):
        return {"status": "TARGET_OFFLINE", "reachable": False, "latency_ms": 4}

    monkeypatch.setattr("deskpilot_hub.mcp_protocol.probe_health", fake_probe)
    dispatcher = _dispatcher([target])
    response = dispatcher._tools_call(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "deskpilot_target_health", "arguments": {"target": "offline-host"}},
        },
        "session",
    )
    assert "error" not in response
    result = response["result"]
    assert result["isError"] is True
    body = result["structuredContent"]
    assert body["error"] == "TARGET_OFFLINE"
    assert body["correlation_id"]
    assert body["hub_version"] == __version__
    assert body["target"] == "offline-host"
    assert "health probe" in body["message"]


def test_unexpected_tool_exception_is_not_jsonrpc_internal_error(monkeypatch):
    dispatcher = _dispatcher([_Target("good-host")])

    def boom(name, arguments):
        raise RuntimeError("synthetic")

    monkeypatch.setattr(dispatcher, "_invoke", boom)
    response = dispatcher._tools_call(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "deskpilot_list_targets", "arguments": {}},
        },
        "session",
    )
    assert response.get("error") is None
    assert response["result"]["isError"] is True
    body = response["result"]["structuredContent"]
    assert body["error"] == "INTERNAL_ERROR"
    assert body["correlation_id"]
    assert body["hub_version"] == __version__
