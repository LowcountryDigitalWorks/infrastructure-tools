"""Inert control-flow tests for rollback snippets in docs/plex-pc-rollout.md."""
from __future__ import annotations

import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

DOC_PATH = Path(__file__).resolve().parent / "docs" / "plex-pc-rollout.md"


def _extract_fenced_block(markdown: str, lang: str, marker: str) -> str:
    pattern = re.compile(rf"```{re.escape(lang)}\n(.*?)\n```", re.DOTALL)
    for match in pattern.finditer(markdown):
        block = match.group(1)
        if marker in block:
            return block
    raise AssertionError(f"Could not find ```{lang} block containing {marker!r}")


def _write_exec(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IRUSR)


class TestRolloutRollbackControlFlow(unittest.TestCase):
    def setUp(self) -> None:
        self.doc = DOC_PATH.read_text(encoding="utf-8")
        self.bash_block = _extract_fenced_block(self.doc, "bash", "run_component_verifier()")
        self.ps_block = _extract_fenced_block(self.doc, "powershell", "Invoke-ComponentVerifier")

    def _run_bash_fixture(
        self,
        *,
        mode: str = "stopped",
        env_value: str = "1",
        webhook_identity_rc: int = 0,
        server_identity_rc: int = 0,
        verifier_stopped_rc: int = 2,
        verifier_stopped_verdict: str = "PASS_PARTIAL",
        ss_rc: int = 0,
        ss_stdout: str = "",
        curl_rc: int = 0,
    ) -> tuple[subprocess.CompletedProcess[str], list[str], Path]:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            bin_dir = root / "bin"
            log_file = root / "calls.log"
            bin_dir.mkdir(parents=True)
            (home / ".config" / "ldw-relay").mkdir(parents=True)
            (home / ".config" / "systemd" / "user").mkdir(parents=True)
            (home / ".local" / "state" / "ldw-relay").mkdir(parents=True)
            (home / "infrastructure-tools" / "chat-relay").mkdir(parents=True)
            env_file = home / ".config" / "ldw-relay" / "grokbot-webhook.env"
            env_file.write_text(f"GROKBOT_WEBHOOK_ENABLED={env_value}\n", encoding="utf-8")
            env_file.chmod(0o600)

            real_python = subprocess.check_output(["which", "python3"], text=True).strip()

            _write_exec(
                bin_dir / "systemctl",
                f"""#!/usr/bin/env bash
echo "systemctl $*" >> "{log_file}"
exit 0
""",
            )
            _write_exec(
                bin_dir / "ss",
                f"""#!/usr/bin/env bash
echo "ss $*" >> "{log_file}"
printf '%s' "{ss_stdout}"
exit {ss_rc}
""",
            )
            _write_exec(
                bin_dir / "curl",
                f"""#!/usr/bin/env bash
echo "curl $*" >> "{log_file}"
if [ {curl_rc} -ne 0 ]; then exit {curl_rc}; fi
echo '{{"status":"READY_READ_ONLY","wake_authority":"NONE"}}'
exit 0
""",
            )
            _write_exec(
                bin_dir / "python3",
                f"""#!{real_python}
import json, sys
from pathlib import Path

args = sys.argv[1:]
log = Path({str(log_file)!r})
with log.open("a", encoding="utf-8") as fh:
    fh.write("python3 " + " ".join(args) + "\\n")

# Inline JSON parser used by run_component_verifier
if len(args) >= 2 and args[0] == "-":
    code = sys.stdin.read()
    ns = {{"__name__": "__main__"}}
    sys.argv = [args[0], *args[1:]]
    exec(compile(code, "<inline>", "exec"), ns)
    sys.exit(0)

if "--check-config" in args and len(args) == 3:
    print(json.dumps({{"status": "OK", "enabled": False}}))
    sys.exit(0)

if "--disposition" in args:
    disp = args[args.index("--disposition") + 1]
    if disp == "identity_only":
        unit_file = args[args.index("--check-unit") + 1]
        if "webhook" in unit_file:
            sys.exit({webhook_identity_rc})
        sys.exit({server_identity_rc})
    if disp == "stopped":
        print(json.dumps({{
            "verdict": {verifier_stopped_verdict!r},
            "external_proof_required": ["ss_socket_absence"],
        }}))
        sys.exit({verifier_stopped_rc})
    if disp == "poll_only":
        print(json.dumps({{"verdict": "PASS"}}))
        sys.exit(0)

if "--check-env" in args:
    exp = args[args.index("--expected-env-value") + 1]
    actual = Path(args[args.index("--check-env") + 1]).read_text(encoding="utf-8")
    if f"GROKBOT_WEBHOOK_ENABLED={{exp}}" in actual:
        print(json.dumps({{"verdict": "PASS_PARTIAL", "external_proof_required": ["unit_identity"]}}))
        sys.exit(2)
    sys.exit(1)

sys.exit(0)
""",
            )

            script = root / "rollback.sh"
            script.write_text(self.bash_block, encoding="utf-8")
            env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "HOME": str(home),
                "MODE": mode,
            }
            proc = subprocess.run(
                ["/usr/bin/bash", str(script)],
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            calls = log_file.read_text(encoding="utf-8").splitlines() if log_file.exists() else []
            backups = list((home / ".config" / "ldw-relay").glob("grokbot-webhook.env.rollback.*"))
            return proc, calls, (backups[0] if backups else Path(""))

    def test_bash_stopped_env_1_continues_past_partial_exit_2_to_ss_proof(self) -> None:
        proc, calls, backup = self._run_bash_fixture(mode="stopped", env_value="1")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertTrue(str(backup))
        self.assertTrue(any("systemctl --user stop ldw-relay-grokbot-webhook.service" in c for c in calls))
        self.assertTrue(any("systemctl --user disable --now ldw-relay-server.service" in c for c in calls))
        self.assertTrue(any(c.startswith("ss -tlnH") for c in calls))

    def test_bash_stopped_env_0_succeeds(self) -> None:
        proc, calls, _ = self._run_bash_fixture(mode="stopped", env_value="0")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertTrue(any(c.startswith("ss -tlnH") for c in calls))

    def test_bash_poll_only_succeeds(self) -> None:
        proc, calls, _ = self._run_bash_fixture(mode="poll_only", env_value="1")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertTrue(any("systemctl --user restart ldw-relay-server.service" in c for c in calls))
        self.assertTrue(any("curl -sf http://127.0.0.1:8788/health" in c for c in calls))

    def test_bash_identity_mismatch_aborts_before_backup_or_stop(self) -> None:
        proc, calls, backup = self._run_bash_fixture(mode="stopped", webhook_identity_rc=1)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(str(backup), ".")
        self.assertFalse(any("systemctl --user stop" in c for c in calls))

    def test_bash_nonzero_ss_query_fails_closed(self) -> None:
        proc, _calls, _ = self._run_bash_fixture(mode="stopped", ss_rc=1)
        self.assertNotEqual(proc.returncode, 0)

    def test_bash_partial_without_pass_partial_verdict_fails_closed(self) -> None:
        proc, calls, _ = self._run_bash_fixture(
            mode="stopped",
            verifier_stopped_rc=2,
            verifier_stopped_verdict="FAIL",
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(any(c.startswith("ss -tlnH") for c in calls))

    def test_powershell_structural_exit_and_identity_guards(self) -> None:
        # Static verification (pwsh is not installed on Linux VM).
        self.assertIn("function Invoke-ComponentVerifier", self.ps_block)
        self.assertIn("$Rc -eq 2 -and $AllowPartial", self.ps_block)
        self.assertIn('verdict -eq "PASS_PARTIAL"', self.ps_block)
        self.assertIn('"--expected-env-value", "1"', self.ps_block)
        self.assertIn('"--expected-env-value", "0"', self.ps_block)
        self.assertIn("Get-NetTCPConnection -State Listen -ErrorAction Stop", self.ps_block)
        # Pre-mutation identity check must appear before backup creation.
        idx_identity = self.ps_block.index("--disposition identity_only")
        idx_backup = self.ps_block.index("Copy-Item -LiteralPath $EnvFile -Destination $Backup")
        self.assertLess(idx_identity, idx_backup)


if __name__ == "__main__":
    unittest.main()
