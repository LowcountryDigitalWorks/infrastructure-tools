"""Config-driven commercial plan catalog. Standard tiers stay quote-configured."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from deskpilot.errors import DeskPilotError

PLAN_IDS = ("free", "founding", "pro", "team")
PLAN_ID_SET = frozenset(PLAN_IDS)
SKU_RE = re.compile(r"^[a-z][a-z0-9-]{1,62}$")
FOUNDING_SKU = "founding-customer-50"
FOUNDING_EXAMPLE_MONTHLY_USD = 50
DEFAULT_GRACE_PERIOD_SECONDS = 259200


def _require_plan_id(value: object) -> str:
    if not isinstance(value, str) or value not in PLAN_ID_SET:
        raise DeskPilotError("PLAN_CONFIG_INVALID", status=500)
    return value


def _require_sku(value: object) -> str:
    if not isinstance(value, str) or not SKU_RE.fullmatch(value):
        raise DeskPilotError("PLAN_CONFIG_INVALID", status=500)
    return value


def _require_positive_int(value: object, *, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise DeskPilotError("PLAN_CONFIG_INVALID", status=500)
    return value


def _require_bool(value: object) -> bool:
    if not isinstance(value, bool):
        raise DeskPilotError("PLAN_CONFIG_INVALID", status=500)
    return value


@dataclass(frozen=True)
class PlanQuotas:
    max_connected_targets: int
    max_concurrent_sessions: int
    oidc_sso_enabled: bool
    audit_log_retention_days: int

    def as_dict(self) -> dict:
        return {
            "audit_log_retention_days": self.audit_log_retention_days,
            "max_concurrent_sessions": self.max_concurrent_sessions,
            "max_connected_targets": self.max_connected_targets,
            "oidc_sso_enabled": self.oidc_sso_enabled,
        }


@dataclass(frozen=True)
class PlanDefinition:
    id: str
    sku: str
    quotas: PlanQuotas
    example_monthly_usd: int | None

    def as_dict(self) -> dict:
        payload = {"id": self.id, "sku": self.sku, **self.quotas.as_dict()}
        if self.example_monthly_usd is not None:
            payload["example_monthly_usd"] = self.example_monthly_usd
        return payload


@dataclass(frozen=True)
class PlanCatalog:
    grace_period_seconds: int
    plans: dict[str, PlanDefinition]
    sku_to_plan: dict[str, str]

    def require_plan(self, plan_id: str) -> PlanDefinition:
        plan = self.plans.get(plan_id)
        if plan is None:
            raise DeskPilotError("PLAN_UNKNOWN", status=400)
        return plan

    def plan_for_sku(self, sku: str) -> PlanDefinition:
        plan_id = self.sku_to_plan.get(sku)
        if plan_id is None:
            raise DeskPilotError("PLAN_SKU_UNKNOWN", status=400)
        return self.require_plan(plan_id)

    def as_dict(self) -> dict:
        return {
            "grace_period_seconds": self.grace_period_seconds,
            "plans": [self.plans[plan_id].as_dict() for plan_id in PLAN_IDS],
        }


def _parse_plan(raw: object) -> PlanDefinition:
    if not isinstance(raw, dict):
        raise DeskPilotError("PLAN_CONFIG_INVALID", status=500)
    plan_id = _require_plan_id(raw.get("id"))
    sku = _require_sku(raw.get("sku"))
    example_monthly_usd = raw.get("example_monthly_usd")
    if plan_id == "founding":
        if sku != FOUNDING_SKU:
            raise DeskPilotError("PLAN_CONFIG_INVALID", status=500)
        if example_monthly_usd is None:
            example_monthly_usd = FOUNDING_EXAMPLE_MONTHLY_USD
        if example_monthly_usd != FOUNDING_EXAMPLE_MONTHLY_USD:
            raise DeskPilotError("PLAN_PRICE_UNCONFIRMED", status=500)
    elif example_monthly_usd is not None:
        raise DeskPilotError("PLAN_PRICE_UNCONFIRMED", status=500)
    quotas = PlanQuotas(
        max_connected_targets=_require_positive_int(raw.get("max_connected_targets")),
        max_concurrent_sessions=_require_positive_int(raw.get("max_concurrent_sessions")),
        oidc_sso_enabled=_require_bool(raw.get("oidc_sso_enabled")),
        audit_log_retention_days=_require_positive_int(raw.get("audit_log_retention_days")),
    )
    return PlanDefinition(
        id=plan_id,
        sku=sku,
        quotas=quotas,
        example_monthly_usd=example_monthly_usd if plan_id == "founding" else None,
    )


def load_plan_catalog(source: str | Path | dict) -> PlanCatalog:
    if isinstance(source, dict):
        payload = source
    else:
        path = Path(source)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise DeskPilotError("PLAN_CONFIG_INVALID", status=500) from exc
    if not isinstance(payload, dict):
        raise DeskPilotError("PLAN_CONFIG_INVALID", status=500)
    grace = payload.get("grace_period_seconds", DEFAULT_GRACE_PERIOD_SECONDS)
    grace_period_seconds = _require_positive_int(grace, minimum=0)
    raw_plans = payload.get("plans")
    if not isinstance(raw_plans, list) or not raw_plans:
        raise DeskPilotError("PLAN_CONFIG_INVALID", status=500)
    plans: dict[str, PlanDefinition] = {}
    sku_to_plan: dict[str, str] = {}
    for item in raw_plans:
        parsed = _parse_plan(item)
        if parsed.id in plans:
            raise DeskPilotError("PLAN_DUPLICATE", status=500)
        if parsed.sku in sku_to_plan:
            raise DeskPilotError("PLAN_SKU_DUPLICATE", status=500)
        plans[parsed.id] = parsed
        sku_to_plan[parsed.sku] = parsed.id
    missing = [plan_id for plan_id in PLAN_IDS if plan_id not in plans]
    if missing:
        raise DeskPilotError("PLAN_CONFIG_INVALID", status=500)
    return PlanCatalog(
        grace_period_seconds=grace_period_seconds,
        plans=plans,
        sku_to_plan=sku_to_plan,
    )
