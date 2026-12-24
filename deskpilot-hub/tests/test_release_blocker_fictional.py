"""GM release-blocker acceptance: doc + script contracts (Linux) and Windows native matrix hook."""

from __future__ import annotations

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
README = REPO_ROOT / "deploy" / "windows" / "README-WINDOWS.md"
PILOT = REPO_ROOT / "deploy" / "windows" / "PRIVATE-AUTHENTICODE-PILOT.md"
INSTALL_PS1 = REPO_ROOT / "deploy" / "windows" / "install-deskpilot-target.ps1"
UNINSTALL_PS1 = REPO_ROOT / "deploy" / "windows" / "uninstall-deskpilot-target.ps1"
FICTIONAL_PS1 = REPO_ROOT / "tests" / "windows" / "test-installer-fictional-regression.ps1"


def test_readme_windows_no_execution_policy_bypass_example() -> None:
    text = README.read_text(encoding="utf-8")
    assert "Set-ExecutionPolicy -Scope Process Bypass" not in text
    assert "-WheelhouseDir" in text
    assert "Restricted" in text or "RemoteSigned" in text


def test_pilot_doc_non_exportable_no_localmachine_root() -> None:
    text = PILOT.read_text(encoding="utf-8")
    assert "NonExportable" in text
    assert "LocalMachine\\Root" not in text or "Never prescribe" in text
    assert "PFX" in text and "Do not" in text


@pytest.mark.parametrize(
    "needle",
    [
        "manifestVersion",
        "firewallRules",
        "coldStage",
        "Register-ScheduledTask",
        "settingsParams.Disable",
    ],
)
def test_install_script_release_blocker_markers(needle: str) -> None:
    assert needle in INSTALL_PS1.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "needle",
    [
        "MANIFEST_REQUIRED",
        "MANIFEST_MALFORMED",
        "MANIFEST_ROOT_MISMATCH",
        "TASK_OWNERSHIP_MISMATCH",
        "INSTALL_ROOT_REPARSE",
        "createdByInstall",
        "Mandatory = $true",
    ],
)
def test_uninstall_script_strict_binding_markers(needle: str) -> None:
    uninstall = UNINSTALL_PS1.read_text(encoding="utf-8")
    assert needle in uninstall
    assert 'InstallRoot = "C:\\LDW\\Apps\\DeskPilot"' not in uninstall


def test_fictional_regression_script_declares_matrix() -> None:
    body = FICTIONAL_PS1.read_text(encoding="utf-8")
    assert "TOTAL $completed/12" in body
    assert "cold-staged install" in body
    assert "incumbent scheduled task" in body