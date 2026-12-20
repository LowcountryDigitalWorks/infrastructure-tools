"""Non-destructive stdio MCP health check for an installed Commander entrypoint."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

PROTOCOL = "2025-11-25"
STATUS = "commander_status"


def _request(rid, method, params=None):
    payload = {"jsonrpc": "2.0", "method": method, "id": rid}
    if params is not None:
        payload["params"] = params
    return payload


def run_smoke(python_exe: Path, entrypoint: Path, timeout: int = 20) -> dict:
    if not python_exe.is_file():
        raise SystemExit(f"SMOKE_PYTHON_MISSING:{python_exe}")
    if not entrypoint.is_file():
        raise SystemExit(f"SMOKE_ENTRYPOINT_MISSING:{entrypoint}")
    messages = [
        _request(1, "initialize", {
            "protocolVersion": PROTOCOL,
            "capabilities": {},
            "clientInfo": {"name": "ldw-commander-windows-verify", "version": "1"},
        }),
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        _request(2, "tools/list"),
        _request(3, "tools/call", {"name": STATUS, "arguments": {}}),
    ]
    stdin = b"".join(json.dumps(item, separators=(",", ":")).encode("utf-8") + b"\n" for item in messages)
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    completed = subprocess.run(
        [str(python_exe), str(entrypoint)],
        input=stdin,
        capture_output=True,
        cwd=str(entrypoint.parent),
        timeout=timeout,
        check=False,
        env=env,
    )
    if completed.returncode != 0:
        raise SystemExit(
            "SMOKE_PROCESS_FAILED:" + completed.stderr.decode("utf-8", errors="replace")
        )
    try:
        responses = [json.loads(line) for line in completed.stdout.splitlines() if line.strip()]
    except json.JSONDecodeError as exc:
        raise SystemExit("SMOKE_RESPONSE_INVALID_JSON") from exc
    if len(responses) != 3:
        raise SystemExit(f"SMOKE_RESPONSE_COUNT:{len(responses)}")
    init, listing, status = responses
    if init.get("result", {}).get("protocolVersion") != PROTOCOL:
        raise SystemExit("SMOKE_PROTOCOL_MISMATCH")
    tools = [tool.get("name") for tool in listing.get("result", {}).get("tools", [])]
    if tools != [STATUS]:
        raise SystemExit("SMOKE_TOOLS_UNEXPECTED")
    try:
        value = json.loads(status["result"]["content"][0]["text"])
    except (KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
        raise SystemExit("SMOKE_STATUS_UNREADABLE") from exc
    expected = {
        "scope": "LOCAL_SYNTHETIC_ONLY",
        "canary_enabled": False,
        "remote": False,
        "privileged": False,
    }
    if value != expected:
        raise SystemExit("SMOKE_STATUS_UNEXPECTED")
    return {
        "ok": True,
        "protocolVersion": PROTOCOL,
        "tools": tools,
        "status": value,
        "serverInfo": init.get("result", {}).get("serverInfo"),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", required=True)
    parser.add_argument("--entrypoint", required=True)
    parser.add_argument("--timeout", type=int, default=20)
    args = parser.parse_args()
    result = run_smoke(Path(args.python), Path(args.entrypoint), timeout=args.timeout)
    json.dump(result, sys.stdout, separators=(",", ":"), sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
