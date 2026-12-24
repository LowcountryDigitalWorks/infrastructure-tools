"""Cold-stage scheduled task must register disabled atomically (no post-register enable window)."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALL_PS1 = REPO_ROOT / "deploy" / "windows" / "install-deskpilot-target.ps1"
INSTALL_TEXT = INSTALL_PS1.read_text(encoding="utf-8")


def _task_registration_region() -> str:
    text = INSTALL_TEXT
    start = text.find("$coldStage = [bool]$SkipTaskStart")
    assert start != -1, "coldStage binding missing from installer"
    end = text.find('Invoke-SimulatedFailure -Stage "AfterTask"', start)
    assert end != -1, "AfterTask stage missing after task registration"
    return text[start:end]


def test_cold_stage_does_not_disable_task_after_register() -> None:
    region = _task_registration_region()
    assert "Disable-ScheduledTask" not in region


def test_cold_stage_settings_disable_before_single_register() -> None:
    region = _task_registration_region()
    register_at = region.find("Register-ScheduledTask")
    assert register_at != -1
    before_register = region[:register_at]
    assert "New-ScheduledTaskSettingsSet" in before_register
    assert "settingsParams.Disable" in before_register or "$settingsParams.Disable" in before_register
    assert "if ($coldStage)" in before_register


def test_register_must_not_run_without_disabled_settings_guard_when_cold() -> None:
    region = _task_registration_region()
    assert "settings.Enabled" in region
    assert "Assert-ColdStageTaskReadback" in region
    assert "CreatedResources.Add" in region
    register_at = region.find("Register-ScheduledTask")
    readback_at = region.find("Assert-ColdStageTaskReadback")
    owned_at = region.find("scheduled_task")
    assert register_at != -1 and owned_at != -1 and readback_at != -1
    assert register_at < owned_at < readback_at


def test_warm_path_settings_guard_present() -> None:
    region = _task_registration_region()
    assert "WARM_PATH_SETTINGS" in region
    assert "settings.Enabled" in region


def test_cold_readback_helper_reports_non_disabled_state() -> None:
    assert "COLD_STAGE_STATE" in INSTALL_TEXT
    assert "Assert-ColdStageTaskReadback" in INSTALL_TEXT