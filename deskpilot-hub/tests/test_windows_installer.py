"""Native Windows installer fixture tests (separate from pytest-only mocks on Linux)."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALL_PS1 = REPO_ROOT / "deploy" / "windows" / "install-deskpilot-target.ps1"
UNINSTALL_PS1 = REPO_ROOT / "deploy" / "windows" / "uninstall-deskpilot-target.ps1"
ROLLBACK_PS1 = REPO_ROOT / "tests" / "windows" / "test-installer-rollback-regression.ps1"
OWNERSHIP_PS1 = REPO_ROOT / "tests" / "windows" / "test-installer-ownership-regression.ps1"
FICTIONAL_PS1 = REPO_ROOT / "tests" / "windows" / "test-installer-fictional-regression.ps1"


def _wheelhouse_paths() -> tuple[Path, Path]:
    import subprocess
    import sys

    subprocess.run(
        [sys.executable, str(REPO_ROOT / "packaging" / "build_wheelhouse.py")],
        check=True,
        cwd=REPO_ROOT,
        timeout=600,
    )
    out = REPO_ROOT / "packaging" / "wheelhouse-output" / sys.platform
    wheels = out / "wheels"
    req = out / "requirements-offline.txt"
    assert wheels.is_dir() and req.is_file()
    return wheels, req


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
    wheels, req = _wheelhouse_paths()
    install_root = tmp_path / "DeskPilotFixture"
    bind_host = "100.64.0.42"
    result = _run_ps(
        INSTALL_PS1,
        "-WheelhouseDir",
        str(wheels),
        "-RequirementsPath",
        str(req),
        "-InstallRoot",
        str(install_root),
        "-SourceRoot",
        str(REPO_ROOT),
        "-BindHost",
        bind_host,
        "-SkipFirewall",
        "-SkipTaskStart",
        "-FixtureInstall",
    )
    assert result.returncode == 0, result.stdout + result.stderr
    token_file = install_root / "target" / "token"
    assert token_file.is_file()
    assert (install_root / "target" / "target.json").is_file()
    assert (install_root / ".venv" / "Scripts" / "deskpilot-hub.exe").is_file()

    manifest = json.loads(
        (install_root / "install-manifest.json").read_text(encoding="utf-8-sig")
    )
    assert manifest["manifestVersion"] == 2
    assert manifest.get("firewallRules") == []
    task_name = manifest["task"]["name"]

    task_info = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-Command",
            f"(Get-ScheduledTask -TaskName '{task_name}' -ErrorAction Stop).Principal.LogonType",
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
            f"(Get-ScheduledTask -TaskName '{task_name}' | Get-ScheduledTaskInfo).ExecutionTimeLimit",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert limit_check.returncode == 0
    limit_value = limit_check.stdout.strip()
    assert limit_value in {"PT0S", "00:00:00", ""}

    disabled_check = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-Command",
            f"(Get-ScheduledTask -TaskName '{task_name}').State",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert disabled_check.returncode == 0
    assert disabled_check.stdout.strip() == "Disabled"
    assert manifest["task"]["coldStage"] is True

    rollback = _run_ps(UNINSTALL_PS1, "-InstallRoot", str(install_root), "-KeepConfig")
    assert rollback.returncode == 0, rollback.stdout + rollback.stderr
    assert install_root.is_dir()
    assert token_file.is_file()

    task_gone = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", f"Get-ScheduledTask -TaskName '{task_name}'"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert task_gone.returncode != 0

    final = _run_ps(UNINSTALL_PS1, "-InstallRoot", str(install_root))
    assert final.returncode == 0, final.stdout + final.stderr
    assert not install_root.exists()


@pytest.mark.skipif(os.name != "nt", reason="native Windows installer regression")
def test_windows_installer_rollback_regression(tmp_path: Path):
    wheels, req = _wheelhouse_paths()
    scratch = tmp_path / "rollback-scratch"
    scratch.mkdir()
    result = _run_ps(
        ROLLBACK_PS1,
        "-Installer",
        str(INSTALL_PS1),
        "-WheelhouseDir",
        str(wheels),
        "-RequirementsPath",
        str(req),
        "-ScratchRoot",
        str(scratch),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "TOTAL 5/5" in result.stdout


@pytest.mark.skipif(os.name != "nt", reason="native Windows installer ownership regression")
def test_windows_installer_ownership_regression(tmp_path: Path):
    wheels, req = _wheelhouse_paths()
    scratch = tmp_path / "ownership-scratch"
    scratch.mkdir()
    result = _run_ps(
        OWNERSHIP_PS1,
        "-Installer",
        str(INSTALL_PS1),
        "-WheelhouseDir",
        str(wheels),
        "-RequirementsPath",
        str(req),
        "-ScratchRoot",
        str(scratch),
        "-SourceRoot",
        str(REPO_ROOT),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "TOTAL 3/3" in result.stdout


@pytest.mark.skipif(os.name != "nt", reason="native Windows fictional regression matrix")
def test_windows_installer_fictional_regression(tmp_path: Path):
    wheels, req = _wheelhouse_paths()
    scratch = tmp_path / "fictional-scratch"
    scratch.mkdir()
    result = _run_ps(
        FICTIONAL_PS1,
        "-Installer",
        str(INSTALL_PS1),
        "-Uninstaller",
        str(UNINSTALL_PS1),
        "-WheelhouseDir",
        str(wheels),
        "-RequirementsPath",
        str(req),
        "-ScratchRoot",
        str(scratch),
        "-SourceRoot",
        str(REPO_ROOT),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "TOTAL 14/14" in result.stdout