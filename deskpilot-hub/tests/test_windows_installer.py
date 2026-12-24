"""Native Windows installer fixture tests (separate from pytest-only mocks on Linux)."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALL_PS1 = REPO_ROOT / "deploy" / "windows" / "install-deskpilot-target.ps1"
UNINSTALL_PS1 = REPO_ROOT / "deploy" / "windows" / "uninstall-deskpilot-target.ps1"
TASK_NAME = "LDW-DeskPilot-Target"
RULE_NAME = "LDW DeskPilot Target 8741"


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
    return subprocess.run(command, capture_output=True, text=True, timeout=600, check=False)


@pytest.mark.skipif(os.name != "nt", reason="native Windows installer fixture")
def test_windows_install_uninstall_rollback_fixture(tmp_path: Path):
    install_root = tmp_path / "DeskPilotFixture"
    bind_host = "100.64.0.42"
    result = _run_ps(
        INSTALL_PS1,
        "-InstallRoot",
        str(install_root),
        "-SourceRoot",
        str(REPO_ROOT),
        "-BindHost",
        bind_host,
        "-SkipFirewall",
        "-SkipTaskStart",
    )
    assert result.returncode == 0, result.stdout + result.stderr
    token_file = install_root / "target" / "token"
    assert token_file.is_file()
    assert (install_root / ".venv" / "Scripts" / "deskpilot-hub.exe").is_file()

    task_info = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-Command",
            f"(Get-ScheduledTask -TaskName '{TASK_NAME}' -ErrorAction Stop).Principal.LogonType",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert task_info.returncode == 0
    assert task_info.stdout.strip() == "Interactive"

    limit_check = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-Command",
            f"(Get-ScheduledTask -TaskName '{TASK_NAME}' | Get-ScheduledTaskInfo).ExecutionTimeLimit",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert limit_check.returncode == 0
    limit_value = limit_check.stdout.strip()
    assert limit_value in {"PT0S", "00:00:00", ""}

    manifest = install_root / "install-manifest.json"
    assert manifest.is_file()

    rollback = _run_ps(UNINSTALL_PS1, "-InstallRoot", str(install_root), "-KeepConfig")
    assert rollback.returncode == 0, rollback.stdout + rollback.stderr
    assert install_root.is_dir()
    assert token_file.is_file()

    task_gone = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", f"Get-ScheduledTask -TaskName '{TASK_NAME}'"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert task_gone.returncode != 0

    final = _run_ps(UNINSTALL_PS1, "-InstallRoot", str(install_root))
    assert final.returncode == 0, final.stdout + final.stderr
    assert not install_root.exists()