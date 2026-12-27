"""Pytest checks for fail-closed private storage (native NTFS on Windows runners)."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from deskpilot_hub.crypto_util import write_private_file
from fixture_permissions import assert_private_permissions, set_fixture_public_read, write_private_fixture

SYNTHETIC = "synthetic-secret-payload-keep-me\n"
REPLACEMENT = "must-not-land-in-file\n"


def test_write_private_file_refuses_world_readable_target(tmp_path: Path):
    path = tmp_path / "cfg" / "token"
    write_private_fixture(path, SYNTHETIC)
    assert_private_permissions(path, 0o600)
    set_fixture_public_read(path, enabled=True)
    try:
        with pytest.raises(PermissionError, match="INSECURE_PERMISSIONS"):
            write_private_file(path, REPLACEMENT)
        assert path.read_text(encoding="utf-8") == SYNTHETIC
    finally:
        set_fixture_public_read(path, enabled=False)


def test_write_private_file_refuses_insecure_parent(tmp_path: Path):
    parent = tmp_path / "cfg"
    parent.mkdir()
    if os.name != "nt":
        parent.chmod(0o755)
    else:
        set_fixture_public_read(parent, enabled=True)
    path = parent / "owner.json"
    try:
        with pytest.raises(PermissionError, match="INSECURE_PERMISSIONS"):
            write_private_file(path, '{"kdf":"scrypt"}\n')
        assert not path.exists()
    finally:
        if os.name == "nt":
            set_fixture_public_read(parent, enabled=False)


def test_windows_installer_script_declares_signed_in_task_contract():
    """Script contract check on Linux CI; native install/uninstall lives in test_windows_installer."""
    script = Path(__file__).resolve().parents[1] / "deploy" / "windows" / "install-deskpilot-target.ps1"
    text = script.read_text(encoding="utf-8")
    assert "AtLogOn" in text
    assert "AtStartup" not in text
    assert "LogonType Interactive" in text
    assert "RunLevel Limited" in text
    assert "ExecutionTimeLimit" in text
    assert "Assert-LastExitCode" in text
    assert "install-manifest.json" in text
    assert "Initialize-DeskPilotFreshTarget" in text
    assert "--fresh-bundle" in text
    assert "Assert-DeskPilotTaskAbsent" in text
    assert "Invoke-DeskPilotNative" in text
    assert "Register-ScheduledTask" in text
    assert "settingsParams.Disable" in text
    register_snippet = text.split("Register-ScheduledTask", 1)[1].split("Invoke-SimulatedFailure", 1)[0]
    assert "-Force" not in register_snippet
    assert "Disable-ScheduledTask" not in register_snippet