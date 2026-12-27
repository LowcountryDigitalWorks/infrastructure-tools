"""Installer ownership / rollback contract (Linux reads script; Windows runs native regression)."""

from __future__ import annotations

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALL_PS1 = REPO_ROOT / "deploy" / "windows" / "install-deskpilot-target.ps1"
OWNERSHIP_PS1 = REPO_ROOT / "tests" / "windows" / "test-installer-ownership-regression.ps1"


@pytest.mark.parametrize(
    "needle",
    [
        "IntendedPaths",
        "IntendedFiles",
        "Register-IntendedPath",
        "Mark-ProvenCreatedPath",
        "Mark-ProvenCreatedFile",
        "Remove-UnprovenIntendedArtifacts",
        "Assert-InstallManifestWritable",
        "EXISTING_INSTALL_MANIFEST",
        "DuringVenv",
        "DuringTokenBundle",
        "BeforeManifest",
    ],
)
def test_installer_ownership_contract_markers(needle: str) -> None:
    text = INSTALL_PS1.read_text(encoding="utf-8")
    assert needle in text, f"missing ownership marker: {needle}"


def test_installer_pre_existing_manifest_refused_before_mutations() -> None:
    text = INSTALL_PS1.read_text(encoding="utf-8")
    pre_throw = text.split("Register-IntendedPath -Ownership $ownership -Path $venv", 1)[0]
    assert "EXISTING_INSTALL_MANIFEST" in pre_throw
    assert "will not be overwritten" in text


@pytest.mark.skipif(
    not OWNERSHIP_PS1.is_file(),
    reason="ownership regression script present",
)
def test_ownership_regression_script_declares_three_cases() -> None:
    body = OWNERSHIP_PS1.read_text(encoding="utf-8")
    assert "DuringVenv" in body
    assert "DuringTokenBundle" in body
    assert "EXISTING_INSTALL_MANIFEST" in body
    assert "TOTAL $completed/3" in body