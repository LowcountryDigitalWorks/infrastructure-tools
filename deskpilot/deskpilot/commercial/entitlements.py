"""Fail-closed workspace entitlements with a self-hosted bypass."""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, replace
from pathlib import Path
from threading import RLock

from deskpilot.commercial.plans import PLAN_ID_SET, PlanCatalog, PlanQuotas
from deskpilot.errors import DeskPilotError

WORKSPACE_ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,62}$")
ACTIVE_STATUSES = frozenset({"active", "trialing"})
GRACE_STATUSES = frozenset({"past_due", "canceled"})
KNOWN_STATUSES = frozenset({
    "active",
    "trialing",
    "past_due",
    "canceled",
    "unpaid",
    "incomplete",
    "incomplete_expired",
    "expired",
    "paused",
})
SELF_HOSTED_QUOTAS = PlanQuotas(
    max_connected_targets=10_000,
    max_concurrent_sessions=10_000,
    oidc_sso_enabled=True,
    audit_log_retention_days=3650,
)


def require_workspace_id(value: object, *, code: str = "WORKSPACE_ID_INVALID", status: int = 400) -> str:
    if not isinstance(value, str) or not WORKSPACE_ID_RE.fullmatch(value):
        raise DeskPilotError(code, status=status)
    return value


def _optional_str(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise DeskPilotError("ENTITLEMENT_CONFIG_INVALID", status=500)
    return value.strip()


def _optional_int(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise DeskPilotError("ENTITLEMENT_CONFIG_INVALID", status=500)
    return value


@dataclass(frozen=True)
class EntitlementRecord:
    workspace_id: str
    plan_id: str
    status: str
    current_period_end: int | None = None
    stripe_customer_id: str | None = None
    stripe_subscription_id: str | None = None
    last_event_id: str | None = None
    last_event_created: int | None = None
    grace_until: int | None = None

    def as_dict(self) -> dict:
        return {
            "current_period_end": self.current_period_end,
            "grace_until": self.grace_until,
            "last_event_created": self.last_event_created,
            "last_event_id": self.last_event_id,
            "plan_id": self.plan_id,
            "status": self.status,
            "stripe_customer_id": self.stripe_customer_id,
            "stripe_subscription_id": self.stripe_subscription_id,
            "workspace_id": self.workspace_id,
        }


@dataclass(frozen=True)
class EntitlementDecision:
    allowed: bool
    reason: str
    mode: str
    workspace_id: str
    plan_id: str | None
    status: str | None
    quotas: PlanQuotas
    grace_until: int | None
    record: EntitlementRecord | None

    def as_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "grace_until": self.grace_until,
            "mode": self.mode,
            "plan_id": self.plan_id,
            "quotas": self.quotas.as_dict(),
            "reason": self.reason,
            "status": self.status,
            "workspace_id": self.workspace_id,
        }


class EntitlementStore:
    def __init__(self, records: dict[str, EntitlementRecord] | None = None):
        self._lock = RLock()
        self._records = dict(records or {})
        self._processed_event_ids: set[str] = set()

    def get(self, workspace_id: str) -> EntitlementRecord | None:
        with self._lock:
            return self._records.get(workspace_id)

    def snapshot(self) -> dict[str, EntitlementRecord]:
        with self._lock:
            return dict(self._records)

    def processed_event_ids(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._processed_event_ids)

    def put(self, record: EntitlementRecord) -> EntitlementRecord:
        with self._lock:
            self._records[record.workspace_id] = record
            return record

    def apply_event(
        self,
        *,
        event_id: str,
        event_created: int,
        workspace_id: str,
        next_record: EntitlementRecord,
    ) -> str:
        if not event_id:
            raise DeskPilotError("STRIPE_EVENT_INVALID", status=400)
        with self._lock:
            if event_id in self._processed_event_ids:
                return "duplicate"
            current = self._records.get(workspace_id)
            if current is not None and current.last_event_created is not None:
                if event_created < current.last_event_created:
                    self._processed_event_ids.add(event_id)
                    return "stale"
                if (
                    event_created == current.last_event_created
                    and current.last_event_id is not None
                    and event_id <= current.last_event_id
                ):
                    self._processed_event_ids.add(event_id)
                    return "stale"
            stored = replace(
                next_record,
                workspace_id=workspace_id,
                last_event_id=event_id,
                last_event_created=event_created,
            )
            self._records[workspace_id] = stored
            self._processed_event_ids.add(event_id)
            return "applied"


def parse_entitlement_record(raw: object) -> EntitlementRecord:
    if not isinstance(raw, dict):
        raise DeskPilotError("ENTITLEMENT_CONFIG_INVALID", status=500)
    workspace_id = require_workspace_id(raw.get("workspace_id"), code="ENTITLEMENT_CONFIG_INVALID", status=500)
    plan_id = raw.get("plan_id")
    if not isinstance(plan_id, str) or plan_id not in PLAN_ID_SET:
        raise DeskPilotError("ENTITLEMENT_CONFIG_INVALID", status=500)
    status = raw.get("status")
    if not isinstance(status, str) or status not in KNOWN_STATUSES:
        raise DeskPilotError("ENTITLEMENT_CONFIG_INVALID", status=500)
    return EntitlementRecord(
        workspace_id=workspace_id,
        plan_id=plan_id,
        status=status,
        current_period_end=_optional_int(raw.get("current_period_end")),
        stripe_customer_id=_optional_str(raw.get("stripe_customer_id")),
        stripe_subscription_id=_optional_str(raw.get("stripe_subscription_id")),
        last_event_id=_optional_str(raw.get("last_event_id")),
        last_event_created=_optional_int(raw.get("last_event_created")),
        grace_until=_optional_int(raw.get("grace_until")),
    )


def load_entitlement_store(source: str | Path | dict | None) -> EntitlementStore:
    if source is None:
        return EntitlementStore()
    if isinstance(source, dict):
        payload = source
    else:
        path = Path(source)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise DeskPilotError("ENTITLEMENT_CONFIG_INVALID", status=500) from exc
    if not isinstance(payload, dict):
        raise DeskPilotError("ENTITLEMENT_CONFIG_INVALID", status=500)
    raw_records = payload.get("entitlements")
    if raw_records is None:
        raw_records = []
    if not isinstance(raw_records, list):
        raise DeskPilotError("ENTITLEMENT_CONFIG_INVALID", status=500)
    records: dict[str, EntitlementRecord] = {}
    for item in raw_records:
        parsed = parse_entitlement_record(item)
        if parsed.workspace_id in records:
            raise DeskPilotError("ENTITLEMENT_DUPLICATE", status=500)
        records[parsed.workspace_id] = parsed
    return EntitlementStore(records)


class EntitlementEngine:
    def __init__(
        self,
        *,
        catalog: PlanCatalog,
        store: EntitlementStore,
        mode: str = "commercial",
        clock=None,
        grace_period_seconds: int | None = None,
    ):
        if mode not in {"commercial", "self-hosted"}:
            raise DeskPilotError("DEPLOYMENT_MODE_INVALID", status=500)
        self.catalog = catalog
        self.store = store
        self.mode = mode
        self._clock = clock or (lambda: int(time.time()))
        self.grace_period_seconds = (
            catalog.grace_period_seconds if grace_period_seconds is None else grace_period_seconds
        )

    @classmethod
    def self_hosted(cls, *, catalog: PlanCatalog, store: EntitlementStore | None = None, clock=None) -> "EntitlementEngine":
        return cls(catalog=catalog, store=store or EntitlementStore(), mode="self-hosted", clock=clock)

    def _now(self) -> int:
        return int(self._clock())

    def evaluate(self, workspace_id: str) -> EntitlementDecision:
        workspace_id = require_workspace_id(workspace_id)
        if self.mode == "self-hosted":
            record = self.store.get(workspace_id)
            return EntitlementDecision(
                allowed=True,
                reason="self_hosted_bypass",
                mode=self.mode,
                workspace_id=workspace_id,
                plan_id=record.plan_id if record else None,
                status=record.status if record else None,
                quotas=SELF_HOSTED_QUOTAS,
                grace_until=None,
                record=record,
            )
        record = self.store.get(workspace_id)
        if record is None:
            return EntitlementDecision(
                allowed=False,
                reason="missing",
                mode=self.mode,
                workspace_id=workspace_id,
                plan_id=None,
                status=None,
                quotas=self.catalog.require_plan("free").quotas,
                grace_until=None,
                record=None,
            )
        plan = self.catalog.require_plan(record.plan_id)
        now = self._now()
        expired = record.current_period_end is not None and record.current_period_end <= now
        if record.status in ACTIVE_STATUSES and not expired:
            return EntitlementDecision(
                allowed=True,
                reason="active",
                mode=self.mode,
                workspace_id=workspace_id,
                plan_id=record.plan_id,
                status=record.status,
                quotas=plan.quotas,
                grace_until=None,
                record=record,
            )
        if record.status in ACTIVE_STATUSES and expired:
            return EntitlementDecision(
                allowed=False,
                reason="expired",
                mode=self.mode,
                workspace_id=workspace_id,
                plan_id=record.plan_id,
                status=record.status,
                quotas=plan.quotas,
                grace_until=None,
                record=record,
            )
        if record.status in GRACE_STATUSES:
            grace_until = record.grace_until
            if grace_until is None:
                anchor = record.current_period_end if record.current_period_end is not None else now
                grace_until = anchor + self.grace_period_seconds
            if now < grace_until:
                return EntitlementDecision(
                    allowed=True,
                    reason="grace",
                    mode=self.mode,
                    workspace_id=workspace_id,
                    plan_id=record.plan_id,
                    status=record.status,
                    quotas=plan.quotas,
                    grace_until=grace_until,
                    record=record,
                )
            return EntitlementDecision(
                allowed=False,
                reason=record.status,
                mode=self.mode,
                workspace_id=workspace_id,
                plan_id=record.plan_id,
                status=record.status,
                quotas=plan.quotas,
                grace_until=grace_until,
                record=record,
            )
        return EntitlementDecision(
            allowed=False,
            reason=record.status if record.status else "denied",
            mode=self.mode,
            workspace_id=workspace_id,
            plan_id=record.plan_id,
            status=record.status,
            quotas=plan.quotas,
            grace_until=record.grace_until,
            record=record,
        )

    def require_access(self, workspace_id: str) -> EntitlementDecision:
        decision = self.evaluate(workspace_id)
        if decision.allowed:
            return decision
        code = {
            "missing": "ENTITLEMENT_MISSING",
            "expired": "ENTITLEMENT_EXPIRED",
            "past_due": "ENTITLEMENT_PAST_DUE",
            "canceled": "ENTITLEMENT_CANCELED",
        }.get(decision.reason, "ENTITLEMENT_DENIED")
        raise DeskPilotError(code, status=402, extra=decision.as_dict())

    def assert_quota(self, workspace_id: str, metric: str, current: int) -> EntitlementDecision:
        decision = self.require_access(workspace_id)
        limits = {
            "connected_targets": decision.quotas.max_connected_targets,
            "concurrent_sessions": decision.quotas.max_concurrent_sessions,
        }
        limit = limits.get(metric)
        if limit is None:
            raise DeskPilotError("ENTITLEMENT_METRIC_UNKNOWN", status=500)
        if current > limit:
            raise DeskPilotError(
                "ENTITLEMENT_QUOTA_EXCEEDED",
                status=402,
                extra={
                    "current": current,
                    "limit": limit,
                    "metric": metric,
                    "plan_id": decision.plan_id,
                    "workspace_id": workspace_id,
                },
            )
        return decision

    def assert_feature(self, workspace_id: str, feature: str) -> EntitlementDecision:
        decision = self.require_access(workspace_id)
        if feature == "oidc_sso":
            if not decision.quotas.oidc_sso_enabled:
                raise DeskPilotError(
                    "ENTITLEMENT_FEATURE_DISABLED",
                    status=402,
                    extra={"feature": feature, "plan_id": decision.plan_id, "workspace_id": workspace_id},
                )
            return decision
        raise DeskPilotError("ENTITLEMENT_FEATURE_UNKNOWN", status=500)

    def inspect(
        self,
        workspace_id: str,
        *,
        connected_targets: int | None = None,
        concurrent_sessions: int | None = None,
    ) -> dict:
        decision = self.evaluate(workspace_id)
        payload = decision.as_dict()
        payload["dry_run"] = True
        payload["record"] = decision.record.as_dict() if decision.record else None
        checks: dict[str, dict] = {}
        if connected_targets is not None:
            checks["connected_targets"] = {
                "current": connected_targets,
                "limit": decision.quotas.max_connected_targets,
                "ok": connected_targets <= decision.quotas.max_connected_targets,
            }
        if concurrent_sessions is not None:
            checks["concurrent_sessions"] = {
                "current": concurrent_sessions,
                "limit": decision.quotas.max_concurrent_sessions,
                "ok": concurrent_sessions <= decision.quotas.max_concurrent_sessions,
            }
        payload["quota_checks"] = checks
        if checks and not all(item["ok"] for item in checks.values()):
            payload["allowed"] = False
            if payload["reason"] in {"active", "grace", "self_hosted_bypass"}:
                payload["reason"] = "quota_exceeded"
        return payload
