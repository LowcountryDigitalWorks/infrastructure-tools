"""Multi-tenant target registry. Tenant A cannot see or control tenant B targets."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from deskpilot.errors import DeskPilotError

TENANT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,62}$")
TARGET_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,62}$")
CONTROL_ACTIONS = frozenset({"status", "enable", "disable"})


def _require_id(value: object, pattern: re.Pattern[str], *, code: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise DeskPilotError(code, status=400)
    return value


def _string_list(raw: object) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise DeskPilotError("TENANT_CONFIG_INVALID", status=500)
    items: list[str] = []
    for entry in raw:
        if not isinstance(entry, str) or not entry.strip():
            raise DeskPilotError("TENANT_CONFIG_INVALID", status=500)
        items.append(entry.strip().lower())
    return tuple(dict.fromkeys(items))


@dataclass(frozen=True)
class TenantTarget:
    name: str
    enabled: bool


@dataclass(frozen=True)
class TenantRecord:
    id: str
    allowed_emails: frozenset[str]
    allowed_domains: frozenset[str]
    targets: dict[str, TenantTarget]

    def matches_email(self, email: str) -> bool:
        normalized = email.strip().lower()
        if normalized in self.allowed_emails:
            return True
        _, _, domain = normalized.partition("@")
        return bool(domain) and domain in self.allowed_domains


@dataclass
class TenantRegistry:
    tenants: dict[str, TenantRecord]

    def tenant_for_email(self, email: str) -> TenantRecord:
        matches = [tenant for tenant in self.tenants.values() if tenant.matches_email(email)]
        if len(matches) != 1:
            raise DeskPilotError("TENANT_UNMAPPED", status=403)
        return matches[0]

    def require_tenant(self, tenant_id: str) -> TenantRecord:
        tenant = self.tenants.get(tenant_id)
        if tenant is None:
            raise DeskPilotError("TENANT_UNKNOWN", status=404)
        return tenant

    def assert_session_tenant(self, session_tenant_id: str, requested_tenant_id: str) -> TenantRecord:
        if session_tenant_id != requested_tenant_id:
            raise DeskPilotError("TENANT_ISOLATION", status=403)
        return self.require_tenant(requested_tenant_id)

    def list_targets(self, session_tenant_id: str, requested_tenant_id: str) -> list[dict]:
        tenant = self.assert_session_tenant(session_tenant_id, requested_tenant_id)
        return [
            {"name": target.name, "enabled": target.enabled}
            for target in sorted(tenant.targets.values(), key=lambda item: item.name)
        ]

    def get_target(self, session_tenant_id: str, requested_tenant_id: str, target_name: str) -> dict:
        tenant = self.assert_session_tenant(session_tenant_id, requested_tenant_id)
        target = tenant.targets.get(target_name)
        if target is None:
            raise DeskPilotError("TARGET_UNKNOWN", status=404)
        return {"name": target.name, "enabled": target.enabled, "tenant_id": tenant.id}

    def control_target(
        self,
        session_tenant_id: str,
        requested_tenant_id: str,
        target_name: str,
        action: str,
    ) -> dict:
        if action not in CONTROL_ACTIONS:
            raise DeskPilotError("TARGET_ACTION_INVALID", status=400)
        tenant = self.assert_session_tenant(session_tenant_id, requested_tenant_id)
        current = tenant.targets.get(target_name)
        if current is None:
            raise DeskPilotError("TARGET_UNKNOWN", status=404)
        enabled = current.enabled
        if action == "enable":
            enabled = True
        elif action == "disable":
            enabled = False
        updated = TenantTarget(name=current.name, enabled=enabled)
        tenant.targets[target_name] = updated
        return {
            "name": updated.name,
            "enabled": updated.enabled,
            "tenant_id": tenant.id,
            "action": action,
        }


def _parse_target(raw: object) -> TenantTarget:
    if not isinstance(raw, dict):
        raise DeskPilotError("TENANT_CONFIG_INVALID", status=500)
    name = _require_id(raw.get("name"), TARGET_NAME_RE, code="TENANT_CONFIG_INVALID")
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        raise DeskPilotError("TENANT_CONFIG_INVALID", status=500)
    return TenantTarget(name=name, enabled=enabled)


def _parse_tenant(raw: object) -> TenantRecord:
    if not isinstance(raw, dict):
        raise DeskPilotError("TENANT_CONFIG_INVALID", status=500)
    tenant_id = _require_id(raw.get("id"), TENANT_ID_RE, code="TENANT_CONFIG_INVALID")
    allowed_emails = frozenset(_string_list(raw.get("allowed_emails")))
    allowed_domains = frozenset(item.lstrip("@") for item in _string_list(raw.get("allowed_domains")))
    if not allowed_emails and not allowed_domains:
        raise DeskPilotError("TENANT_ALLOWLIST_REQUIRED", status=500)
    raw_targets = raw.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise DeskPilotError("TENANT_CONFIG_INVALID", status=500)
    targets: dict[str, TenantTarget] = {}
    for item in raw_targets:
        parsed = _parse_target(item)
        if parsed.name in targets:
            raise DeskPilotError("TENANT_TARGET_DUPLICATE", status=500)
        targets[parsed.name] = parsed
    return TenantRecord(
        id=tenant_id,
        allowed_emails=allowed_emails,
        allowed_domains=allowed_domains,
        targets=targets,
    )


def load_tenant_registry(source: str | Path | dict) -> TenantRegistry:
    if isinstance(source, dict):
        payload = source
    else:
        path = Path(source)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise DeskPilotError("TENANT_CONFIG_INVALID", status=500) from exc
    if not isinstance(payload, dict):
        raise DeskPilotError("TENANT_CONFIG_INVALID", status=500)
    raw_tenants = payload.get("tenants")
    if not isinstance(raw_tenants, list) or not raw_tenants:
        raise DeskPilotError("TENANT_CONFIG_INVALID", status=500)
    tenants: dict[str, TenantRecord] = {}
    claimed_emails: set[str] = set()
    claimed_domains: set[str] = set()
    for item in raw_tenants:
        parsed = _parse_tenant(item)
        if parsed.id in tenants:
            raise DeskPilotError("TENANT_DUPLICATE", status=500)
        overlap_emails = claimed_emails.intersection(parsed.allowed_emails)
        overlap_domains = claimed_domains.intersection(parsed.allowed_domains)
        if overlap_emails or overlap_domains:
            raise DeskPilotError("TENANT_IDENTITY_OVERLAP", status=500)
        claimed_emails.update(parsed.allowed_emails)
        claimed_domains.update(parsed.allowed_domains)
        tenants[parsed.id] = parsed
    return TenantRegistry(tenants=tenants)
