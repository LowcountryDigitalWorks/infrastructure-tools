"""Fail-closed plan entitlements, quotas, grace, and self-hosted bypass."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from deskpilot.__main__ import main
from deskpilot.commercial.entitlements import (
    EntitlementEngine,
    EntitlementRecord,
    load_entitlement_store,
)
from deskpilot.commercial.plans import load_plan_catalog
from deskpilot.errors import DeskPilotError
from conftest import frozen_clock

ROOT = Path(__file__).resolve().parents[1]
NOW = 1_700_000_000
PLANS = load_plan_catalog(ROOT / "config" / "plans.example.json")


def _engine(records: dict | None = None, *, mode: str = "commercial", now: int = NOW, grace: int | None = 100):
    payload = []
    for record in (records or {}).values():
        payload.append(record.as_dict() if isinstance(record, EntitlementRecord) else record)
    store = load_entitlement_store({"entitlements": payload})
    return EntitlementEngine(
        catalog=PLANS,
        store=store,
        mode=mode,
        clock=frozen_clock(now),
        grace_period_seconds=grace,
    )


def _record(**overrides) -> EntitlementRecord:
    payload = {
        "workspace_id": "tenant-a",
        "plan_id": "founding",
        "status": "active",
        "current_period_end": NOW + 1000,
    }
    payload.update(overrides)
    return EntitlementRecord(**payload)


def test_example_catalog_keeps_founding_price_and_quote_configured_tiers():
    founding = PLANS.require_plan("founding")
    assert founding.sku == "founding-customer-50"
    assert founding.example_monthly_usd == 50
    assert PLANS.require_plan("pro").example_monthly_usd is None
    assert PLANS.require_plan("team").example_monthly_usd is None
    raw = json.loads((ROOT / "config" / "plans.example.json").read_text(encoding="utf-8"))
    prices = [item.get("example_monthly_usd") for item in raw["plans"] if "example_monthly_usd" in item]
    assert prices == [50]


def test_unconfirmed_list_price_is_rejected():
    payload = json.loads((ROOT / "config" / "plans.example.json").read_text(encoding="utf-8"))
    payload["plans"][2]["example_monthly_usd"] = 99
    with pytest.raises(DeskPilotError) as denied:
        load_plan_catalog(payload)
    assert denied.value.code == "PLAN_PRICE_UNCONFIRMED"


def test_missing_entitlement_fails_closed_in_commercial_mode():
    engine = _engine()
    decision = engine.evaluate("tenant-a")
    assert decision.allowed is False
    assert decision.reason == "missing"
    with pytest.raises(DeskPilotError) as missing:
        engine.require_access("tenant-a")
    assert missing.value.code == "ENTITLEMENT_MISSING"
    assert missing.value.status == 402


def test_expired_active_record_fails_closed():
    engine = _engine({"tenant-a": _record(current_period_end=NOW - 1)})
    decision = engine.evaluate("tenant-a")
    assert decision.allowed is False
    assert decision.reason == "expired"
    with pytest.raises(DeskPilotError) as expired:
        engine.require_access("tenant-a")
    assert expired.value.code == "ENTITLEMENT_EXPIRED"


def test_past_due_and_canceled_honor_configurable_grace_then_fail_closed():
    past_due = _record(status="past_due", current_period_end=NOW - 10, grace_until=NOW + 50)
    engine = _engine({"tenant-a": past_due}, now=NOW, grace=100)
    allowed = engine.require_access("tenant-a")
    assert allowed.allowed is True
    assert allowed.reason == "grace"

    expired_grace = _engine({"tenant-a": past_due}, now=NOW + 50, grace=100)
    with pytest.raises(DeskPilotError) as past:
        expired_grace.require_access("tenant-a")
    assert past.value.code == "ENTITLEMENT_PAST_DUE"

    canceled = _record(status="canceled", current_period_end=NOW, grace_until=NOW + 20)
    still_grace = _engine({"tenant-a": canceled}, now=NOW + 10)
    assert still_grace.require_access("tenant-a").reason == "grace"
    after = _engine({"tenant-a": canceled}, now=NOW + 20)
    with pytest.raises(DeskPilotError) as canceled_err:
        after.require_access("tenant-a")
    assert canceled_err.value.code == "ENTITLEMENT_CANCELED"


def test_quota_enforcement_for_targets_sessions_and_sso():
    engine = _engine({"tenant-a": _record(plan_id="free")})
    engine.assert_quota("tenant-a", "connected_targets", 1)
    with pytest.raises(DeskPilotError) as targets:
        engine.assert_quota("tenant-a", "connected_targets", 2)
    assert targets.value.code == "ENTITLEMENT_QUOTA_EXCEEDED"
    with pytest.raises(DeskPilotError) as sessions:
        engine.assert_quota("tenant-a", "concurrent_sessions", 2)
    assert sessions.value.code == "ENTITLEMENT_QUOTA_EXCEEDED"
    with pytest.raises(DeskPilotError) as sso:
        engine.assert_feature("tenant-a", "oidc_sso")
    assert sso.value.code == "ENTITLEMENT_FEATURE_DISABLED"

    founding = _engine({"tenant-a": _record(plan_id="founding")})
    founding.assert_feature("tenant-a", "oidc_sso")
    founding.assert_quota("tenant-a", "connected_targets", 3)


def test_self_hosted_bypass_allows_missing_records_and_sso():
    engine = _engine(mode="self-hosted")
    decision = engine.require_access("ldw-beats-01")
    assert decision.allowed is True
    assert decision.reason == "self_hosted_bypass"
    engine.assert_feature("officepc", "oidc_sso")
    engine.assert_quota("officepc", "connected_targets", 25)


def test_entitlements_check_cli_is_read_only_dry_run(capsys):
    code = main([
        "entitlements-check",
        "--plans", str(ROOT / "config" / "plans.example.json"),
        "--entitlements", str(ROOT / "config" / "entitlements.example.json"),
        "--workspace-id", "tenant-a",
        "--mode", "commercial",
        "--connected-targets", "1",
        "--now", str(NOW),
    ])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert code == 0
    assert payload["allowed"] is True
    assert payload["dry_run"] is True
    assert payload["plan_id"] == "founding"

    denied = main([
        "entitlements-check",
        "--plans", str(ROOT / "config" / "plans.example.json"),
        "--entitlements", str(ROOT / "config" / "entitlements.example.json"),
        "--workspace-id", "missing-workspace",
        "--mode", "commercial",
        "--now", str(NOW),
    ])
    denied_payload = json.loads(capsys.readouterr().out)
    assert denied == 3
    assert denied_payload["allowed"] is False
    assert denied_payload["reason"] == "missing"
