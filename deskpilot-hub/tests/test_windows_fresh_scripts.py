"""Windows-only PowerShell fixture scripts for fresh-bundle installer contract."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALL_PS1 = REPO_ROOT / "deploy" / "windows" / "install-deskpilot-target.ps1"
PREFLIGHT_PS1 = REPO_ROOT / "tests" / "windows" / "test-fresh-resource-preflight.ps1"
CALLER_PS1 = REPO_ROOT / "tests" / "windows" / "test-fresh-target-caller.ps1"
CALLER_CLI_PS1 = REPO_ROOT / "tests" / "windows" / "test-fresh-target-caller-cli.ps1"
SYNTHETIC_FIXTURE = REPO_ROOT / "tests" / "windows" / "fixtures" / "fresh-target-native-fixture.py"


def _run_ps(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    command = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(script),
        *args,
    ]
    return subprocess.run(command, capture_output=True, text=True, timeout=300, check=False)


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell installer fixtures")
def test_fresh_resource_preflight_script():
    result = _run_ps(PREFLIGHT_PS1, "-Installer", str(INSTALL_PS1))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "TOTAL 14/14" in result.stdout


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell installer fixtures")
def test_fresh_target_caller_fixture_script(tmp_path: Path):
    wrapper = tmp_path / "synthetic-hub.cmd"
    wrapper.write_text(
        f'@echo off\r\n"{sys.executable}" "{SYNTHETIC_FIXTURE}" %*\r\n',
        encoding="ascii",
    )
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    result = _run_ps(CALLER_PS1, "-FixtureExe", str(wrapper), "-Scratch", str(scratch))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "13/13 fixture cases passed" in result.stdout


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell installer fixtures")
def test_native_windows_wheelhouse_verify_script():
    verify = REPO_ROOT / "packaging" / "verify_wheelhouse.ps1"
    subprocess.run(
        [sys.executable, str(REPO_ROOT / "packaging" / "build_wheelhouse.py")],
        check=True,
        cwd=REPO_ROOT,
        timeout=600,
    )
    result = _run_ps(str(verify))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "verified" in result.stdout.lower()


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell installer fixtures")
def test_fresh_target_caller_real_cli_script(tmp_path: Path):
    hub_cmd = tmp_path / "hub-cli.cmd"
    hub_cmd.write_text(
        f'@echo off\r\n"{sys.executable}" -m deskpilot_hub.cli %*\r\n',
        encoding="ascii",
    )
    subprocess.run(
        [sys.executable, "-m", "pip", "install", "-q", str(REPO_ROOT)],
        check=True,
        timeout=300,
        cwd=REPO_ROOT,
    )
    hub_exe = str(hub_cmd)
    scratch = tmp_path / "scratch-cli"
    scratch.mkdir()
    result = _run_ps(CALLER_CLI_PS1, "-HubExe", str(hub_exe), "-Scratch", str(scratch))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "4/4 real CLI integration cases passed" in result.stdout


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell installer fixtures")
def test_fresh_bundle_cli_json_contract(tmp_path: Path):
    """Quick native check that init-target --fresh-bundle prints one JSON line on Windows."""
    parent = tmp_path / "private-parent"
    parent.mkdir()
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT)
    from deskpilot_hub.crypto_util import chmod_private_dir

    chmod_private_dir(parent)
    target = parent / "target"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "deskpilot_hub.cli",
            "init-target",
            "--fresh-bundle",
            "--config-dir",
            str(target),
            "--sandbox-dir",
            str(target / "sandbox"),
            "--token-out",
            str(target / "token"),
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["state"] == "TARGET_INITIALIZED"
    assert (target / "target.json").is_file()