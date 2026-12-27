"""Unit tests for chat-relay/rollout_verifier.py."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rollout_verifier as rv  # noqa: E402


LINUX_EXEC_ARGV = [
    "/usr/bin/python3.11",
    "/opt/ldw/infrastructure-tools/chat-relay/relay_server.py",
    "--host",
    "127.0.0.1",
    "--port",
    "8788",
    "--store-dir",
    "/var/lib/ldw-relay/store",
]

LINUX_UNIT_STOPPED = (
    "Id=ldw-relay-server.service\n"
    "FragmentPath=/home/ldw/.config/systemd/user/ldw-relay-server.service\n"
    "ActiveState=inactive\n"
    "SubState=dead\n"
    "UnitFileState=disabled\n"
    "WorkingDirectory=/opt/ldw/infrastructure-tools\n"
    "User=ldw\n"
    "ExecStart={ path=/usr/bin/python3.11 ; argv[]=/usr/bin/python3.11 "
    "/opt/ldw/infrastructure-tools/chat-relay/relay_server.py --host 127.0.0.1 "
    "--port 8788 --store-dir /var/lib/ldw-relay/store ; ignore_errors=no ; }\n"
)

LINUX_UNIT_POLL_ONLY = LINUX_UNIT_STOPPED.replace(
    "ActiveState=inactive\nSubState=dead\nUnitFileState=disabled\n",
    "ActiveState=active\nSubState=running\nUnitFileState=enabled\n",
)

WIN_ARGS_ARGV = [
    "-3.11",
    r"C:\LDW\infrastructure-tools\chat-relay\relay_server.py",
    "--host",
    "127.0.0.1",
    "--port",
    "8788",
    "--store-dir",
    r"C:\LDW\relay-data\store",
]

WIN_ARGS_STR = (
    r'-3.11 "C:\LDW\infrastructure-tools\chat-relay\relay_server.py" '
    r'--host 127.0.0.1 --port 8788 --store-dir "C:\LDW\relay-data\store"'
)


def _win_task_dict(
    *,
    task_name: str = "LDW-CrewStew-Relay",
    task_path: str = "\\",
    state: str = "Disabled",
    principal: str = r"PLEX-PC\ldw",
    execute: str = r"C:\Windows\py.exe",
    arguments: str = WIN_ARGS_STR,
    workdir: str = r"C:\LDW\infrastructure-tools",
    trigger_enabled: bool = False,
) -> dict:
    return {
        "TaskName": task_name,
        "TaskPath": task_path,
        "State": state,
        "Principal": {"UserId": principal},
        "Actions": [
            {
                "Execute": execute,
                "Arguments": arguments,
                "WorkingDirectory": workdir,
            }
        ],
        "Triggers": [{"Enabled": trigger_enabled}],
    }


class TestLinuxSystemdVerifier(unittest.TestCase):
    def _verify(self, raw: str, *, disposition: str = "stopped", checkout: str | None = "/opt/ldw/infrastructure-tools", **overrides):
        kwargs = {
            "expected_id": "ldw-relay-server.service",
            "expected_fragment_path": "/home/ldw/.config/systemd/user/ldw-relay-server.service",
            "expected_working_directory": "/opt/ldw/infrastructure-tools",
            "expected_user": "ldw",
            "expected_exec_argv": LINUX_EXEC_ARGV,
            "expected_checkout": checkout,
            "disposition": disposition,
        }
        kwargs.update(overrides)
        return rv.verify_linux_unit(raw, **kwargs)

    def test_exact_match_stopped_passes(self) -> None:
        res = self._verify(LINUX_UNIT_STOPPED, disposition="stopped")
        self.assertTrue(res.ok, res.errors)
        self.assertTrue(res.details["exec_argv_matched"])
        self.assertEqual(res.details["exec_argv_len"], len(LINUX_EXEC_ARGV))

    def test_exact_match_poll_only_passes(self) -> None:
        res = self._verify(LINUX_UNIT_POLL_ONLY, disposition="poll_only")
        self.assertTrue(res.ok, res.errors)

    def test_plain_exec_start_exact_match_passes(self) -> None:
        raw = LINUX_UNIT_STOPPED.replace(
            "{ path=/usr/bin/python3.11 ; argv[]=/usr/bin/python3.11 "
            "/opt/ldw/infrastructure-tools/chat-relay/relay_server.py --host 127.0.0.1 "
            "--port 8788 --store-dir /var/lib/ldw-relay/store ; ignore_errors=no ; }",
            "/usr/bin/python3.11 /opt/ldw/infrastructure-tools/chat-relay/relay_server.py "
            "--host 127.0.0.1 --port 8788 --store-dir /var/lib/ldw-relay/store",
        )
        res = self._verify(raw)
        self.assertTrue(res.ok, res.errors)

    def test_rejects_substring_spoofed_script(self) -> None:
        spoofed = LINUX_UNIT_STOPPED.replace("relay_server.py", "relay_server.py.evil.py")
        res = self._verify(spoofed)
        self.assertFalse(res.ok)
        self.assertTrue(any("ExecStart argv mismatch" in e and "values redacted" in e for e in res.errors))
        self.assertFalse(any("evil.py" in e for e in res.errors))

    def test_rejects_extra_arg(self) -> None:
        extra = LINUX_UNIT_STOPPED.replace(
            "--store-dir /var/lib/ldw-relay/store ;",
            "--store-dir /var/lib/ldw-relay/store --debug ;",
        )
        res = self._verify(extra)
        self.assertFalse(res.ok)
        self.assertTrue(any("ExecStart argv mismatch" in e for e in res.errors))

    def test_rejects_reordered_args(self) -> None:
        reordered = LINUX_UNIT_STOPPED.replace(
            "--host 127.0.0.1 --port 8788",
            "--port 8788 --host 127.0.0.1",
        )
        res = self._verify(reordered)
        self.assertFalse(res.ok)
        self.assertTrue(any("ExecStart argv mismatch" in e for e in res.errors))

    def test_rejects_mismatched_user_and_workdir(self) -> None:
        bad = LINUX_UNIT_STOPPED.replace("User=ldw", "User=root").replace(
            "WorkingDirectory=/opt/ldw/infrastructure-tools",
            "WorkingDirectory=/tmp/evil-checkout",
        )
        res = self._verify(bad)
        self.assertFalse(res.ok)
        self.assertTrue(any("User mismatch" in e for e in res.errors))
        self.assertTrue(any("WorkingDirectory mismatch" in e for e in res.errors))

    def test_rejects_non_pinned_checkout_mismatch(self) -> None:
        res = self._verify(LINUX_UNIT_STOPPED, checkout="/opt/ldw/pinned-73bb192d")
        self.assertFalse(res.ok)
        self.assertTrue(any("pinned checkout" in e for e in res.errors))

    def test_rejects_path_argv0_mismatch(self) -> None:
        bad = LINUX_UNIT_STOPPED.replace(
            "path=/usr/bin/python3.11 ; argv[]=/usr/bin/python3.11",
            "path=/usr/bin/python3.12 ; argv[]=/usr/bin/python3.11",
        )
        res = self._verify(bad)
        self.assertFalse(res.ok)
        self.assertTrue(any("does not match argv[0]" in e for e in res.errors))

    def test_rejects_duplicate_systemd_property(self) -> None:
        dup = LINUX_UNIT_STOPPED + "User=root\n"
        res = self._verify(dup)
        self.assertFalse(res.ok)
        self.assertTrue(any("Duplicate systemd property" in e for e in res.errors))

    def test_rejects_failed_state_as_stopped(self) -> None:
        failed = LINUX_UNIT_STOPPED.replace("ActiveState=inactive", "ActiveState=failed")
        res = self._verify(failed, disposition="stopped")
        self.assertFalse(res.ok)
        self.assertTrue(any("ActiveState='inactive'" in e for e in res.errors))

    def test_rejects_inactive_as_poll_only(self) -> None:
        res = self._verify(LINUX_UNIT_STOPPED, disposition="poll_only")
        self.assertFalse(res.ok)
        self.assertTrue(any("ActiveState='active'" in e for e in res.errors))


class TestWindowsTaskVerifier(unittest.TestCase):
    def _verify(self, payload: dict | str, *, disposition: str = "stopped", checkout: str | None = r"C:\LDW\infrastructure-tools"):
        raw = payload if isinstance(payload, str) else json.dumps(payload)
        return rv.verify_windows_task(
            raw,
            expected_task_name="LDW-CrewStew-Relay",
            expected_task_path="\\",
            expected_principal=r"PLEX-PC\ldw",
            expected_execute=r"C:\Windows\py.exe",
            expected_arguments_argv=WIN_ARGS_ARGV,
            expected_working_directory=r"C:\LDW\infrastructure-tools",
            expected_checkout=checkout,
            disposition=disposition,
        )

    def test_exact_match_stopped_passes(self) -> None:
        res = self._verify(_win_task_dict(), disposition="stopped")
        self.assertTrue(res.ok, res.errors)
        self.assertTrue(res.details["arguments_argv_matched"])
        self.assertEqual(res.details["arguments_argv_len"], len(WIN_ARGS_ARGV))

    def test_exact_match_poll_only_passes(self) -> None:
        res = self._verify(
            _win_task_dict(state="Running", trigger_enabled=True),
            disposition="poll_only",
        )
        self.assertTrue(res.ok, res.errors)

    def test_rejects_basename_spoofed_execute(self) -> None:
        res = self._verify(_win_task_dict(execute=r"C:\Temp\py.exe"))
        self.assertFalse(res.ok)
        self.assertTrue(any("Actions[0].Execute mismatch" in e for e in res.errors))

    def test_rejects_substring_spoofed_arguments(self) -> None:
        bad_args = WIN_ARGS_STR + " --extra-flag"
        res = self._verify(_win_task_dict(arguments=bad_args))
        self.assertFalse(res.ok)
        self.assertTrue(any("Arguments argv mismatch" in e and "values redacted" in e for e in res.errors))
        self.assertFalse(any("--extra-flag" in e for e in res.errors))

    def test_rejects_mismatched_principal(self) -> None:
        res = self._verify(_win_task_dict(principal=r"NT AUTHORITY\SYSTEM"))
        self.assertFalse(res.ok)
        self.assertTrue(any("Principal.UserId mismatch" in e for e in res.errors))

    def test_rejects_multiple_actions(self) -> None:
        d = _win_task_dict()
        d["Actions"].append(d["Actions"][0])
        res = self._verify(d)
        self.assertFalse(res.ok)
        self.assertTrue(any("exactly one action" in e for e in res.errors))

    def test_rejects_missing_working_directory(self) -> None:
        d = _win_task_dict()
        del d["Actions"][0]["WorkingDirectory"]
        res = self._verify(d)
        self.assertFalse(res.ok)
        self.assertTrue(any("WorkingDirectory" in e for e in res.errors))

    def test_rejects_enabled_trigger_when_stopped(self) -> None:
        res = self._verify(_win_task_dict(state="Disabled", trigger_enabled=True), disposition="stopped")
        self.assertFalse(res.ok)
        self.assertTrue(any("Enabled=False" in e for e in res.errors))

    def test_rejects_truncated_json(self) -> None:
        res = self._verify('{"TaskName": "LDW-CrewStew-Relay"')
        self.assertFalse(res.ok)
        self.assertTrue(any("truncated" in e.lower() or "malformed" in e.lower() for e in res.errors))

    def test_rejects_duplicate_json_keys(self) -> None:
        raw = '{"TaskName":"LDW-CrewStew-Relay","TaskName":"evil"}'
        res = self._verify(raw)
        self.assertFalse(res.ok)
        self.assertTrue(any("Duplicate JSON key" in e for e in res.errors))


class TestEnvAndJsonVerifiers(unittest.TestCase):
    def test_env_canonical_zero_passes(self) -> None:
        raw = "# comment\nFOO=bar\nGROKBOT_WEBHOOK_ENABLED=0\n"
        res = rv.verify_env_content(raw, expected_value="0")
        self.assertTrue(res.ok, res.errors)

    def test_env_rejects_duplicate(self) -> None:
        raw = "GROKBOT_WEBHOOK_ENABLED=0\nGROKBOT_WEBHOOK_ENABLED=0\n"
        res = rv.verify_env_content(raw)
        self.assertFalse(res.ok)
        self.assertTrue(any("Duplicate" in e for e in res.errors))

    def test_env_rejects_export_alias(self) -> None:
        raw = "export GROKBOT_WEBHOOK_ENABLED=0\n"
        res = rv.verify_env_content(raw)
        self.assertFalse(res.ok)
        self.assertTrue(any("export" in e for e in res.errors))

    def test_env_rejects_whitespace_normalized_alias(self) -> None:
        raw = "  GROKBOT_WEBHOOK_ENABLED=0\n"
        res = rv.verify_env_content(raw)
        self.assertFalse(res.ok)
        self.assertTrue(any("whitespace" in e for e in res.errors))

    def test_env_rejects_spaced_key_alias(self) -> None:
        raw = "GROKBOT_WEBHOOK_ENABLED =0\n"
        res = rv.verify_env_content(raw)
        self.assertFalse(res.ok)
        self.assertTrue(any("non-canonical key" in e for e in res.errors))

    def test_env_rejects_ambiguous_value(self) -> None:
        raw = "GROKBOT_WEBHOOK_ENABLED=false\n"
        res = rv.verify_env_content(raw)
        self.assertFalse(res.ok)
        self.assertTrue(any("ambiguous" in e for e in res.errors))

    def test_check_config_requires_strict_bool_false(self) -> None:
        self.assertTrue(rv.verify_check_config_json('{"status":"OK","enabled":false}').ok)
        self.assertFalse(rv.verify_check_config_json('{"status":"OK","enabled":0}').ok)
        self.assertFalse(rv.verify_check_config_json('{"status":"OK","enabled":"false"}').ok)
        self.assertFalse(rv.verify_check_config_json('{"status":"OK","enabled":true}').ok)
        self.assertFalse(rv.verify_check_config_json('{"status":"OK","enabled":').ok)

    def test_health_json_poll_only_and_rejections(self) -> None:
        good = '{"ok":true,"status":"READY_READ_ONLY","wake_authority":"NONE"}'
        self.assertTrue(rv.verify_health_json(good, disposition="poll_only").ok)
        self.assertFalse(
            rv.verify_health_json('{"ok":1,"status":"READY_READ_ONLY","wake_authority":"NONE"}').ok
        )
        self.assertFalse(
            rv.verify_health_json('{"ok":true,"status":"READY_READ_ONLY","wake_authority":"ACTIVE"}').ok
        )
        self.assertFalse(
            rv.verify_health_json('{"ok":true,"status":"READY_READ_ONLY","wake_authority":"NONE"').ok
        )
        self.assertFalse(
            rv.verify_health_json('{"ok":NaN,"status":"READY_READ_ONLY","wake_authority":"NONE"}').ok
        )


class TestCLI(unittest.TestCase):
    def test_cli_linux_json_pass_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            unit_p = tdir / "unit.txt"
            env_p = tdir / "relay.env"
            cfg_p = tdir / "cfg.json"
            health_p = tdir / "health.json"
            exp_p = tdir / "expect.json"

            unit_p.write_text(LINUX_UNIT_STOPPED, encoding="utf-8")
            env_p.write_text("GROKBOT_WEBHOOK_ENABLED=0\n", encoding="utf-8")
            cfg_p.write_text('{"status":"OK","enabled":false}', encoding="utf-8")
            health_p.write_text('{"ok":true,"status":"READY_READ_ONLY","wake_authority":"NONE"}', encoding="utf-8")
            exp_p.write_text(
                json.dumps(
                    {
                        "id": "ldw-relay-server.service",
                        "fragment_path": "/home/ldw/.config/systemd/user/ldw-relay-server.service",
                        "working_directory": "/opt/ldw/infrastructure-tools",
                        "user": "ldw",
                        "exec_argv": LINUX_EXEC_ARGV,
                        "pinned_checkout": "/opt/ldw/infrastructure-tools",
                    }
                ),
                encoding="utf-8",
            )

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = rv.main(
                    [
                        "--platform", "linux",
                        "--disposition", "stopped",
                        "--check-unit", str(unit_p),
                        "--check-env", str(env_p),
                        "--check-config", str(cfg_p),
                        "--expect-json", str(exp_p),
                        "--format", "json",
                    ]
                )
            self.assertEqual(rc, 2, buf.getvalue())
            out = json.loads(buf.getvalue())
            self.assertTrue(out["ok"])
            self.assertEqual(out["status"], "PASS_PARTIAL")
            self.assertFalse(out["complete_bundle"])
            self.assertTrue(out["partial"])
            self.assertEqual(out["external_proof_required"], ["process_socket_absence"])
            self.assertEqual(len(out["checks"]), 3)

            # Corrupt env file -> exit 1
            env_p.write_text("export GROKBOT_WEBHOOK_ENABLED=0\n", encoding="utf-8")
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = rv.main(
                    [
                        "--platform", "linux",
                        "--check-env", str(env_p),
                        "--format", "table",
                    ]
                )
            self.assertEqual(rc2, 1)
            self.assertIn("FAIL", buf2.getvalue())




class TestTR451Regressions(unittest.TestCase):
    def test_windows_null_state_rejected(self) -> None:
        doc = _win_task_dict()
        doc["State"] = None
        res = rv.verify_windows_task(
            json.dumps(doc),
            expected_task_name="LDW-CrewStew-Relay",
            expected_task_path="\\",
            expected_principal="PLEXPC\\eddie",
            expected_execute=r"C:\Windows\py.exe",
            expected_arguments_argv=WIN_ARGS_ARGV,
            expected_working_directory=r"C:\Users\eddie\infrastructure-tools",
            disposition="stopped",
        )
        self.assertFalse(res.ok)
        self.assertTrue(any("State" in e for e in res.errors))

    def test_windows_unresolved_py_exe_rejected(self) -> None:
        doc = _win_task_dict(execute="py.exe")
        res = rv.verify_windows_task(
            json.dumps(doc),
            expected_task_name="LDW-CrewStew-Relay",
            expected_task_path="\\",
            expected_principal="PLEXPC\\eddie",
            expected_execute="py.exe",
            expected_arguments_argv=WIN_ARGS_ARGV,
            expected_working_directory=r"C:\Users\eddie\infrastructure-tools",
            disposition="stopped",
        )
        self.assertFalse(res.ok)
        self.assertTrue(any("unresolved" in e for e in res.errors))

    def test_linux_stopped_rejects_non_dead_substate(self) -> None:
        bad = LINUX_UNIT_STOPPED.replace("SubState=dead", "SubState=running")
        res = rv.verify_linux_unit(
            bad,
            expected_id="ldw-relay-server.service",
            expected_fragment_path="/home/eddie/.config/systemd/user/ldw-relay-server.service",
            expected_working_directory="/home/eddie/infrastructure-tools",
            expected_user="eddie",
            expected_exec_argv=LINUX_EXEC_ARGV,
            disposition="stopped",
        )
        self.assertFalse(res.ok)
        self.assertTrue(any("SubState" in e for e in res.errors))

    def test_live_health_rejected_under_stopped_disposition(self) -> None:
        health = json.dumps({"ok": True, "status": "READY_READ_ONLY", "wake_authority": "NONE"})
        res = rv.verify_health_json(health, disposition="stopped")
        self.assertFalse(res.ok)


class TestTR460Regressions(unittest.TestCase):
    def test_identity_only_passes_full_regardless_of_active_state(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            unit_p = Path(td) / "unit.txt"
            exp_p = Path(td) / "expect.json"
            unit_p.write_text(
                "\n".join([
                    "Id=ldw-relay-server.service",
                    "FragmentPath=/home/ldw/.config/systemd/user/ldw-relay-server.service",
                    "ActiveState=active",
                    "SubState=running",
                    "UnitFileState=enabled",
                    "WorkingDirectory=/opt/ldw/infrastructure-tools",
                    "User=ldw",
                    f"ExecStart={{ path={LINUX_EXEC_ARGV[0]} ; argv[]={' '.join(LINUX_EXEC_ARGV)} ; }}",
                ]) + "\n",
                encoding="utf-8",
            )
            exp_p.write_text(
                json.dumps({
                    "id": "ldw-relay-server.service",
                    "fragment_path": "/home/ldw/.config/systemd/user/ldw-relay-server.service",
                    "working_directory": "/opt/ldw/infrastructure-tools",
                    "user": "ldw",
                    "exec_argv": LINUX_EXEC_ARGV,
                    "pinned_checkout": "/opt/ldw/infrastructure-tools",
                }),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = rv.main([
                    "--platform", "linux",
                    "--disposition", "identity_only",
                    "--check-unit", str(unit_p),
                    "--expect-json", str(exp_p),
                    "--format", "json",
                ])
            self.assertEqual(rc, 0, buf.getvalue())
            out = json.loads(buf.getvalue())
            self.assertEqual(out["status"], "PASS_FULL")
            self.assertTrue(out["complete_bundle"])
            self.assertFalse(out["partial"])


if __name__ == "__main__":
    unittest.main()
