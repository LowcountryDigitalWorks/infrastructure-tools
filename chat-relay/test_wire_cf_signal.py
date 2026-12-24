"""Offline unit tests for `chat-relay/deploy/wire_cf_signal.sh` (zero secrets, zero live calls)."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "deploy" / "wire_cf_signal.sh"

SAMPLE_UNIT = """[Unit]
Description=LDW Relay Server

[Service]
Type=simple
ExecStart=/usr/bin/python3 chat-relay/relay_server.py --port 8788
Restart=on-failure

[Install]
WantedBy=default.target
"""


class WireCfSignalTests(unittest.TestCase):
    def _run_wire(
        self,
        args: list[str],
        *,
        home: Path,
        extra_path: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["HOME"] = str(home)
        if extra_path is not None:
            env["PATH"] = f"{extra_path}{os.pathsep}{env.get('PATH', '')}"
        return subprocess.run(
            ["bash", str(SCRIPT_PATH), *args],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def _setup_home(self, root: Path, *, env_content: str, unit_content: str = SAMPLE_UNIT) -> tuple[Path, Path]:
        env_dir = root / ".config" / "ldw-relay"
        unit_dir = root / ".config" / "systemd" / "user"
        env_dir.mkdir(parents=True, exist_ok=True)
        unit_dir.mkdir(parents=True, exist_ok=True)
        env_file = env_dir / "cf-signal.env"
        env_file.write_text(env_content, encoding="utf-8")
        os.chmod(env_file, 0o600)
        unit_file = unit_dir / "ldw-relay-server.service"
        unit_file.write_text(unit_content, encoding="utf-8")
        os.chmod(unit_file, 0o600)
        return env_file, unit_file

    def test_bash_syntax_valid(self) -> None:
        proc = subprocess.run(
            ["bash", "-n", str(SCRIPT_PATH)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)

    def test_dry_run_idempotency_and_already_wired_noop(self) -> None:
        secret = "synthetic-wire-secret-never-print-0001"
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            _, unit_file = self._setup_home(
                home,
                env_content=f"LDW_SIGNAL_WRITE_TOKEN={secret}\n",
            )
            worker_url = "https://ldw-relay-signal.example.invalid"

            p1 = self._run_wire(["--dry-run", "--url", worker_url], home=home)
            self.assertEqual(p1.returncode, 0, msg=p1.stderr)
            self.assertIn("WOULD_UPDATE", p1.stdout)
            self.assertIn("ExecStart untouched", p1.stdout)
            self.assertNotIn(secret, p1.stdout + p1.stderr)
            self.assertEqual(unit_file.read_text(encoding="utf-8"), SAMPLE_UNIT)

            # Simulate already-wired unit matching the exact lines wire_cf_signal.sh emits.
            wired_unit = SAMPLE_UNIT.replace(
                "ExecStart=",
                (
                    f"EnvironmentFile=-{home / '.config' / 'ldw-relay' / 'cf-signal.env'}\n"
                    f"Environment=LDW_SIGNAL_WORKER_URL={worker_url}\n"
                    "ExecStart="
                ),
                1,
            )
            unit_file.write_text(wired_unit, encoding="utf-8")

            p2 = self._run_wire(["--dry-run", "--url", worker_url], home=home)
            self.assertEqual(p2.returncode, 0, msg=p2.stderr)
            self.assertIn("UNCHANGED", p2.stdout)
            self.assertNotIn(secret, p2.stdout + p2.stderr)
            self.assertEqual(unit_file.read_text(encoding="utf-8"), wired_unit)

    def test_legacy_signal_write_token_fails_fast_without_secret_leak(self) -> None:
        secret = "legacy-secret-must-not-leak-9999"
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            self._setup_home(home, env_content=f"SIGNAL_WRITE_TOKEN={secret}\n")
            proc = self._run_wire(["--dry-run"], home=home)
            self.assertEqual(proc.returncode, 2)
            combined = proc.stdout + proc.stderr
            self.assertIn("SIGNAL_WRITE_TOKEN", combined)
            self.assertIn("LDW_SIGNAL_WRITE_TOKEN", combined)
            self.assertNotIn(secret, combined)

    def test_missing_token_and_missing_unit_fail_fast(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            _, unit_file = self._setup_home(home, env_content="LDW_SIGNAL_WRITE_TOKEN=\n")
            p_empty = self._run_wire(["--dry-run"], home=home)
            self.assertEqual(p_empty.returncode, 2)
            self.assertIn("LDW_SIGNAL_WRITE_TOKEN", p_empty.stderr)

            unit_file.unlink()
            env_file = home / ".config" / "ldw-relay" / "cf-signal.env"
            env_file.write_text("LDW_SIGNAL_WRITE_TOKEN=synthetic-ok-token\n", encoding="utf-8")
            p_no_unit = self._run_wire(["--dry-run"], home=home)
            self.assertEqual(p_no_unit.returncode, 2)
            self.assertIn("Missing systemd user unit", p_no_unit.stderr)

    def test_full_run_reuses_cli_poke_and_increments_rooms_seq(self) -> None:
        secret = "synthetic-e2e-wire-token-7777"
        state = {"seq": 4, "posts": []}

        class _FakeWorkerHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/signal/pilot-room":
                    body = json.dumps(
                        {
                            "contract_version": "v0",
                            "wake_authority": "NONE",
                            "rooms": {"pilot-room": {"seq": state["seq"], "event_type": "message_persisted"}},
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("ETag", f'"etag-{state["seq"]}"')
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                if self.headers.get("Authorization") != f"Bearer {secret}":
                    self.send_response(401)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                state["posts"].append(payload)
                state["seq"] = payload["seq"]
                body = json.dumps(
                    {
                        "decision": "EMIT",
                        "wake_authority": "NONE",
                        "etag": f'"etag-{state["seq"]}"',
                        "rooms": {"pilot-room": payload},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("ETag", f'"etag-{state["seq"]}"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = HTTPServer(("127.0.0.1", 0), _FakeWorkerHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                home = Path(td)
                self._setup_home(home, env_content=f"LDW_SIGNAL_WRITE_TOKEN={secret}\n")
                bin_dir = home / "bin"
                bin_dir.mkdir()
                for name, body in {
                    "systemctl": "#!/usr/bin/env bash\nexit 0\n",
                    "curl": "#!/usr/bin/env bash\necho '{\"status\":\"READY_READ_ONLY\"}'\n",
                    "journalctl": "#!/usr/bin/env bash\necho '{\"cf_signal_enabled\":true}'\n",
                }.items():
                    shim = bin_dir / name
                    shim.write_text(body, encoding="utf-8")
                    shim.chmod(shim.stat().st_mode | stat.S_IXUSR)

                proc = self._run_wire(
                    ["--url", f"http://127.0.0.1:{port}", "--room", "pilot-room"],
                    home=home,
                    extra_path=bin_dir,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
                self.assertNotIn(secret, proc.stdout + proc.stderr)
                self.assertEqual(len(state["posts"]), 1)
                self.assertEqual(state["posts"][0]["seq"], 5)
                self.assertEqual(state["posts"][0]["room_id"], "pilot-room")
                self.assertIn("[OK] CF Signal Worker wired and verified", proc.stdout)
        finally:
            server.shutdown()
            server.server_close()


    def test_all_deploy_scripts_bash_syntax_and_hardening(self) -> None:
        deploy_dir = SCRIPT_PATH.parent
        scripts = [
            deploy_dir / "enable_tailscale_serve.sh",
            deploy_dir / "setup_relay_server.sh",
            deploy_dir / "wire_cf_signal.sh",
            deploy_dir / "cf-signal-worker" / "setup_cf_worker.sh",
        ]
        for s in scripts:
            proc = subprocess.run(["bash", "-n", str(s)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, msg=f"{s.name}: {proc.stderr or proc.stdout}")
            text = s.read_text(encoding="utf-8")
            self.assertIn("set -euo pipefail", text, msg=s.name)
        for s in (deploy_dir / "setup_relay_server.sh", deploy_dir / "cf-signal-worker" / "setup_cf_worker.sh"):
            lines = s.read_text(encoding="utf-8").splitlines()
            umask_idx = next((i for i, l in enumerate(lines) if l.strip() == "umask 077"), -1)
            self.assertNotEqual(umask_idx, -1, msg=f"missing umask 077 in {s.name}")
            self.assertLess(umask_idx, 65, msg=f"umask 077 too late in {s.name}")

    def test_invalid_port_room_and_url_rejected(self) -> None:
        setup_script = SCRIPT_PATH.parent / "setup_relay_server.sh"
        p_port = subprocess.run(["bash", str(setup_script), "--port", "99999"], capture_output=True, text=True, check=False)
        self.assertEqual(p_port.returncode, 2)
        p_room = subprocess.run(["bash", str(setup_script), "--room", "bad room;id"], capture_output=True, text=True, check=False)
        self.assertEqual(p_room.returncode, 2)

        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            self._setup_home(home, env_content="LDW_SIGNAL_WRITE_TOKEN=synthetic-ok-token\n")
            p_url = self._run_wire(["--dry-run", "--url", "https://bad.example/a b"], home=home)
            self.assertEqual(p_url.returncode, 2)
            p_wroom = self._run_wire(["--dry-run", "--room", "bad room"], home=home)
            self.assertEqual(p_wroom.returncode, 2)

if __name__ == "__main__":
    unittest.main()
