"""Inert control-flow tests for rollback snippets in docs/plex-pc-rollout.md.

Covers exact typed ``rollout_verifier.py`` JSON schema (``ok``, ``status``,
``platform``, ``disposition``, ``complete_bundle``, ``partial``,
``external_proof_required``, and ``checks``), dual-unit pre-mutation identity
checks, exact single non-clobbering backup preservation inside
``TemporaryDirectory`` scope, redacted PID-only process absence + socket
absence proofs, and static PowerShell structural checks (``pwsh`` absent on
this Linux VM).
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import tempfile
import unittest
from dataclasses import dataclass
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


@dataclass(frozen=True)
class BackupSnapshot:
    name: str
    is_regular: bool
    is_symlink: bool
    mode: int
    content: bytes


@dataclass(frozen=True)
class RollbackRunResult:
    returncode: int
    stdout: str
    stderr: str
    calls: list[str]
    backups: list[BackupSnapshot]
    final_env_bytes: bytes


def _verify_single_preserved_backup(backups: list[BackupSnapshot], expected_bytes: bytes) -> None:
    """Strictly require exactly one regular, non-symlink 0600 backup matching original bytes."""
    if len(backups) != 1:
        raise AssertionError(f"Expected exactly 1 backup, found {len(backups)}: {[b.name for b in backups]}")
    b = backups[0]
    if b.is_symlink or not b.is_regular:
        raise AssertionError(f"Backup {b.name!r} must be a regular non-symlink file")
    if stat.S_IMODE(b.mode) != 0o600:
        raise AssertionError(f"Backup {b.name!r} mode expected 0600, got {oct(stat.S_IMODE(b.mode))}")
    if b.content != expected_bytes:
        raise AssertionError(f"Backup {b.name!r} bytes mismatch: got {b.content!r}, expected {expected_bytes!r}")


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
        verifier_stopped_ok: bool = True,
        verifier_stopped_status: str = "PASS_PARTIAL",
        verifier_stopped_platform: str = "linux",
        verifier_stopped_external: list[str] | None = None,
        verifier_stopped_use_legacy_verdict_key: bool = False,
        ss_rc: int = 0,
        ss_stdout: str = "",
        pgrep_rc: int = 1,
        pgrep_stdout: str = "",
        curl_rc: int = 0,
    ) -> tuple[RollbackRunResult, bytes]:
        exp_ext = ["process_socket_absence"] if verifier_stopped_external is None else verifier_stopped_external
        original_env_bytes = f"GROKBOT_WEBHOOK_ENABLED={env_value}\nFICTIONAL_KEY=fixture-only\n".encode("utf-8")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            bin_dir = root / "bin"
            log_file = root / "calls.log"
            bin_dir.mkdir(parents=True)
            cfg_dir = home / ".config" / "ldw-relay"
            cfg_dir.mkdir(parents=True)
            (home / ".config" / "systemd" / "user").mkdir(parents=True)
            (home / ".local" / "state" / "ldw-relay").mkdir(parents=True)
            (home / "infrastructure-tools" / "chat-relay").mkdir(parents=True)
            env_file = cfg_dir / "grokbot-webhook.env"
            env_file.write_bytes(original_env_bytes)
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
                bin_dir / "pgrep",
                f"""#!/usr/bin/env bash
echo "pgrep $*" >> "{log_file}"
printf '%s' "{pgrep_stdout}"
exit {pgrep_rc}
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
        rc = {webhook_identity_rc} if "webhook" in unit_file else {server_identity_rc}
        status = "PASS_FULL" if rc == 0 else "FAIL"
        print(json.dumps({{
            "ok": rc == 0,
            "status": status,
            "platform": "linux",
            "disposition": "identity_only",
            "complete_bundle": rc == 0,
            "partial": rc != 0,
            "external_proof_required": [],
            "checks": [{{"name": "linux_unit", "ok": rc == 0, "disposition": "identity_only", "errors": [] if rc == 0 else ["mismatch"]}}],
        }}))
        sys.exit(rc)
    if disp == "stopped" and "--check-unit" in args:
        if {verifier_stopped_use_legacy_verdict_key!r}:
            payload = {{"verdict": {verifier_stopped_status!r}, "external_proof_required": ["process_socket_absence"]}}
        else:
            payload = {{
                "ok": {verifier_stopped_ok!r},
                "status": {verifier_stopped_status!r},
                "platform": {verifier_stopped_platform!r},
                "disposition": "stopped",
                "complete_bundle": False,
                "partial": True,
                "external_proof_required": {exp_ext!r},
                "checks": [
                    {{"name": "linux_unit", "ok": True, "disposition": "stopped", "errors": []}},
                    {{"name": "env", "ok": True, "errors": []}},
                    {{"name": "check_config", "ok": True, "errors": []}},
                ],
            }}
        print(json.dumps(payload))
        sys.exit({verifier_stopped_rc})
    if disp == "poll_only":
        print(json.dumps({{
            "ok": True,
            "status": "PASS_FULL",
            "platform": "linux",
            "disposition": "poll_only",
            "complete_bundle": True,
            "partial": False,
            "external_proof_required": [],
            "checks": [
                {{"name": "linux_unit", "ok": True, "disposition": "poll_only", "errors": []}},
                {{"name": "env", "ok": True, "errors": []}},
                {{"name": "check_config", "ok": True, "errors": []}},
                {{"name": "health", "ok": True, "disposition": "poll_only", "errors": []}},
            ],
        }}))
        sys.exit(0)

if "--check-env" in args:
    exp = args[args.index("--expected-env-value") + 1]
    actual = Path(args[args.index("--check-env") + 1]).read_text(encoding="utf-8")
    if f"GROKBOT_WEBHOOK_ENABLED={{exp}}" in actual:
        print(json.dumps({{
            "ok": True,
            "status": "PASS_PARTIAL",
            "platform": "linux",
            "disposition": "stopped",
            "complete_bundle": False,
            "partial": True,
            "external_proof_required": ["process_socket_absence"],
            "checks": [{{"name": "env", "ok": True, "errors": []}}],
        }}))
        sys.exit(2)
    print(json.dumps({{
        "ok": False,
        "status": "FAIL",
        "platform": "linux",
        "disposition": "stopped",
        "complete_bundle": False,
        "partial": True,
        "external_proof_required": ["process_socket_absence"],
        "checks": [{{"name": "env", "ok": False, "errors": ["mismatch"]}}],
    }}))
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
            backups: list[BackupSnapshot] = []
            for p in sorted(cfg_dir.glob("grokbot-webhook.env.rollback.*")):
                st = p.lstat()
                backups.append(
                    BackupSnapshot(
                        name=p.name,
                        is_regular=stat.S_ISREG(st.st_mode),
                        is_symlink=stat.S_ISLNK(st.st_mode),
                        mode=st.st_mode,
                        content=p.read_bytes() if stat.S_ISREG(st.st_mode) else b"",
                    )
                )
            final_env_bytes = env_file.read_bytes()
            return (
                RollbackRunResult(
                    returncode=proc.returncode,
                    stdout=proc.stdout,
                    stderr=proc.stderr,
                    calls=calls,
                    backups=backups,
                    final_env_bytes=final_env_bytes,
                ),
                original_env_bytes,
            )

    def test_backup_verifier_rejects_omission_duplicate_and_wrong_bytes(self) -> None:
        good = BackupSnapshot("env.rollback.1", True, False, 0o100600, b"ORIG")
        with self.assertRaises(AssertionError):
            _verify_single_preserved_backup([], b"ORIG")
        with self.assertRaises(AssertionError):
            _verify_single_preserved_backup([good, BackupSnapshot("env.rollback.2", True, False, 0o100600, b"ORIG")], b"ORIG")
        with self.assertRaises(AssertionError):
            _verify_single_preserved_backup([BackupSnapshot("env.rollback.1", True, False, 0o100600, b"WRONG")], b"ORIG")
        with self.assertRaises(AssertionError):
            _verify_single_preserved_backup([BackupSnapshot("env.rollback.1", False, True, 0o120600, b"ORIG")], b"ORIG")

    def test_bash_stopped_env_1_preserves_single_backup_and_runs_socket_and_process_proof(self) -> None:
        res, orig = self._run_bash_fixture(mode="stopped", env_value="1")
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        _verify_single_preserved_backup(res.backups, orig)
        self.assertIn(b"GROKBOT_WEBHOOK_ENABLED=0\n", res.final_env_bytes)
        self.assertTrue(any("systemctl --user stop ldw-relay-grokbot-webhook.service" in c for c in res.calls))
        self.assertTrue(any("systemctl --user disable --now ldw-relay-server.service" in c for c in res.calls))
        self.assertTrue(any(c.startswith("ss -tlnH") for c in res.calls))
        self.assertTrue(any(c.startswith("pgrep -f") for c in res.calls))
        idx_wh_id = next(i for i, c in enumerate(res.calls) if "webhook_unit_pre.txt" in c and "identity_only" in c)
        idx_sv_id = next(i for i, c in enumerate(res.calls) if "server_unit_pre.txt" in c and "identity_only" in c)
        idx_env = next(i for i, c in enumerate(res.calls) if "--check-env" in c)
        self.assertLess(idx_wh_id, idx_env)
        self.assertLess(idx_sv_id, idx_env)

    def test_bash_stopped_env_0_preserves_single_backup(self) -> None:
        res, orig = self._run_bash_fixture(mode="stopped", env_value="0")
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        _verify_single_preserved_backup(res.backups, orig)
        self.assertEqual(res.final_env_bytes, orig)
        self.assertTrue(any(c.startswith("ss -tlnH") for c in res.calls))
        self.assertTrue(any(c.startswith("pgrep -f") for c in res.calls))

    def test_bash_poll_only_succeeds(self) -> None:
        res, orig = self._run_bash_fixture(mode="poll_only", env_value="1")
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        _verify_single_preserved_backup(res.backups, orig)
        self.assertTrue(any("systemctl --user restart ldw-relay-server.service" in c for c in res.calls))
        self.assertTrue(any("curl -sf http://127.0.0.1:8788/health" in c for c in res.calls))

    def test_bash_webhook_identity_mismatch_leaves_zero_backups_and_untouched_env(self) -> None:
        res, orig = self._run_bash_fixture(mode="stopped", webhook_identity_rc=1)
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(len(res.backups), 0)
        self.assertEqual(res.final_env_bytes, orig)
        self.assertFalse(any("systemctl --user stop" in c for c in res.calls))

    def test_bash_server_identity_mismatch_leaves_zero_backups_and_untouched_env(self) -> None:
        res, orig = self._run_bash_fixture(mode="stopped", server_identity_rc=1)
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(len(res.backups), 0)
        self.assertEqual(res.final_env_bytes, orig)
        self.assertFalse(any("systemctl --user stop" in c for c in res.calls))

    def test_bash_nonzero_ss_query_fails_closed(self) -> None:
        res, _orig = self._run_bash_fixture(mode="stopped", ss_rc=1)
        self.assertNotEqual(res.returncode, 0)

    def test_bash_process_still_running_reports_bounded_pid_without_argv_leak(self) -> None:
        res, _orig = self._run_bash_fixture(
            mode="stopped",
            pgrep_rc=0,
            pgrep_stdout="12345\n67890\n",
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("count=2", res.stderr)
        self.assertIn("first_pid=12345", res.stderr)
        self.assertNotIn("relay_server.py", res.stderr)

    def test_bash_pgrep_query_error_fails_closed(self) -> None:
        res, _orig = self._run_bash_fixture(mode="stopped", pgrep_rc=2)
        self.assertNotEqual(res.returncode, 0)

    def test_bash_wrong_platform_or_external_proof_list_fails_closed(self) -> None:
        res_plat, _ = self._run_bash_fixture(mode="stopped", verifier_stopped_platform="windows")
        self.assertNotEqual(res_plat.returncode, 0)
        res_ext, _ = self._run_bash_fixture(mode="stopped", verifier_stopped_external=["unexpected_proof"])
        self.assertNotEqual(res_ext.returncode, 0)

    def test_bash_legacy_verdict_key_without_status_fails_closed(self) -> None:
        res, _orig = self._run_bash_fixture(
            mode="stopped",
            verifier_stopped_rc=2,
            verifier_stopped_status="PASS_PARTIAL",
            verifier_stopped_use_legacy_verdict_key=True,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(any(c.startswith("ss -tlnH") for c in res.calls))

    def test_bash_partial_without_pass_partial_status_fails_closed(self) -> None:
        res, _orig = self._run_bash_fixture(
            mode="stopped",
            verifier_stopped_rc=2,
            verifier_stopped_ok=False,
            verifier_stopped_status="FAIL",
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(any(c.startswith("ss -tlnH") for c in res.calls))

    def test_bash_existing_backup_fails_closed_without_overwrite_or_skip(self) -> None:
        # Execute the exact backup snippet from plex-pc-rollout.md against a pre-existing backup path.
        lines = self.bash_block.splitlines()
        start = next(i for i, ln in enumerate(lines) if ln.startswith("BACKUP_FILE="))
        end = next(i for i, ln in enumerate(lines[start:], start) if ln.startswith("chmod 0600"))
        snippet = "\n".join(lines[start : end + 1])
        self.assertNotIn("cp -p --no-clobber", snippet)
        self.assertIn('cat "$ENV_FILE" > "$BACKUP_FILE"', snippet)
        self.assertIn('if [ -e "$BACKUP_FILE" ] || [ -L "$BACKUP_FILE" ]; then', snippet)
        with tempfile.TemporaryDirectory() as td:
            env_file = Path(td) / "webhook.env"
            env_file.write_bytes(b"GROKBOT_WEBHOOK_ENABLED=1\n")
            # Pre-create the exact backup path that a same-second PID collision would target.
            # Run via bash with a stubbed `date` returning a fixed timestamp.
            bin_dir = Path(td) / "bin"
            bin_dir.mkdir()
            date_stub = bin_dir / "date"
            date_stub.write_text("#!/usr/bin/env bash\necho 20261227T200000Z\n", encoding="utf-8")
            date_stub.chmod(0o755)
            wrapper = Path(td) / "run_bak.sh"
            wrapper.write_text(
                f"#!/usr/bin/env bash\nset -euo pipefail\nENV_FILE={env_file}\n{snippet}\n",
                encoding="utf-8",
            )
            wrapper.chmod(0o755)
            # Launch via a known PID using `exec` after pre-creating the collision target.
            collision = Path(f"{env_file}.rollback.20261227T200000Z.999999")
            collision.write_bytes(b"EXISTING_BACKUP_SENTINEL\n")
            # Use bash directly with $$ overridden by inspecting a fixed snippet line replacing $$.
            fixed_snippet = snippet.replace("$$", "999999")
            env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'ENV_FILE="{env_file}"\n{fixed_snippet}'],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("already exists", proc.stderr)
            self.assertEqual(collision.read_bytes(), b"EXISTING_BACKUP_SENTINEL\n")

    def test_powershell_structural_predicates_sockets_process_and_backup_guards(self) -> None:
        # Static verification (pwsh is not installed on Linux VM).
        self.assertIn("function Invoke-ComponentVerifier", self.ps_block)
        self.assertIn("$Parsed.status -eq $ExpStatus", self.ps_block)
        self.assertIn("$Parsed.platform -eq $ExpectedPlatform", self.ps_block)
        self.assertIn("$Parsed.disposition -eq $ExpectedDisposition", self.ps_block)
        self.assertIn("process_socket_absence", self.ps_block)
        self.assertNotIn("verdict", self.ps_block)
        self.assertIn('"--expected-env-value", "1"', self.ps_block)
        self.assertIn('"--expected-env-value", "0"', self.ps_block)
        self.assertIn("$_.LocalPort -eq 8788", self.ps_block)
        self.assertNotIn('@("127.0.0.1", "0.0.0.0", "::1", "::")', self.ps_block)
        self.assertIn("OrdinalIgnoreCase", self.ps_block)
        self.assertIn("$null -eq $_.CommandLine", self.ps_block)
        self.assertIn("UNKNOWN process absence proof", self.ps_block)
        self.assertIn("Test-Path -LiteralPath $Backup", self.ps_block)
        self.assertNotIn("Copy-Item -LiteralPath $EnvFile -Destination $Backup -Force", self.ps_block)
        idx_identity = self.ps_block.index("--disposition identity_only")
        idx_backup = self.ps_block.index("Copy-Item -LiteralPath $EnvFile -Destination $Backup")
        self.assertLess(idx_identity, idx_backup)


if __name__ == "__main__":
    unittest.main()
