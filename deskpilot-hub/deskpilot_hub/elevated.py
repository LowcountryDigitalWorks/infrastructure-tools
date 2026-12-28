"""Time-boxed elevated leases and owner approval requests."""
from __future__ import annotations

import json
import secrets
import time
from pathlib import Path
from threading import RLock

from deskpilot_hub.config import ELEVATED_FILE, HubConfig
from deskpilot_hub.crypto_util import write_private_file
from deskpilot_hub.errors import HubError

ELEVATED_SCOPES = frozenset({
    "service_status",
    "service_restart",
    "system_diagnostics",
    "extended_fs_read",
})
DEFAULT_TTL_MINUTES = 15
MIN_TTL_MINUTES = 1
MAX_TTL_MINUTES = 60
MAX_REASON_CHARS = 240


def _now() -> int:
    return int(time.time())


def _load_json(path: Path, default: dict) -> dict:
    if not path.is_file():
        write_private_file(path, json.dumps(default, indent=2) + "\n")
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default
    return data if isinstance(data, dict) else default


def _save_json(path: Path, data: dict) -> None:
    write_private_file(path, json.dumps(data, indent=2, sort_keys=True) + "\n")


def validate_ttl_minutes(value: object, *, default: int = DEFAULT_TTL_MINUTES) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise HubError("ELEVATED_TTL_INVALID")
    if not MIN_TTL_MINUTES <= value <= MAX_TTL_MINUTES:
        raise HubError("ELEVATED_TTL_INVALID")
    return value


class ElevatedStore:
    def __init__(self, config: HubConfig):
        self.config = config
        self._lock = RLock()
        self._data = _load_json(config.path(ELEVATED_FILE), {"pending": {}, "leases": {}})

    def approval_url(self, approval_id: str | None = None) -> str:
        base = self.config.issuer.rstrip("/") + "/approvals"
        if approval_id:
            return f"{base}#{approval_id}"
        return base

    def status(self) -> dict:
        with self._lock:
            data = self._reload()
            self._gc(data)
            now = _now()
            leases = []
            for lease in data.setdefault("leases", {}).values():
                if not isinstance(lease, dict):
                    continue
                remaining = int(lease.get("expires_at", 0)) - now
                if remaining <= 0:
                    continue
                leases.append({
                    "lease_id": lease.get("lease_id"),
                    "target": lease.get("target"),
                    "scope": lease.get("scope"),
                    "ttl_seconds": remaining,
                    "expires_at": lease.get("expires_at"),
                    "requested_ttl_minutes": lease.get("requested_ttl_minutes", lease.get("ttl_minutes")),
                    "approved_ttl_minutes": lease.get("ttl_minutes"),
                })
            pending = []
            for item in data.setdefault("pending", {}).values():
                if isinstance(item, dict) and item.get("status") == "pending_owner_approval":
                    pending.append({
                        "approval_id": item.get("approval_id"),
                        "target": item.get("target"),
                        "scope": item.get("scope"),
                        "reason": item.get("reason"),
                        "ttl_minutes": item.get("ttl_minutes"),
                        "created_at": item.get("created_at"),
                        "status": item.get("status"),
                    })
            _save_json(self.config.path(ELEVATED_FILE), data)
            return {
                "mode": "elevated" if leases else "standard",
                "leases": leases,
                "pending": pending,
            }

    def request(self, *, target: object, scope: object, reason: object, ttl_minutes: object = None) -> dict:
        if not isinstance(target, str) or not target:
            raise HubError("MALFORMED_ARGUMENTS")
        if not isinstance(scope, str) or scope not in ELEVATED_SCOPES:
            raise HubError("ELEVATED_SCOPE_INVALID")
        if not isinstance(reason, str) or not reason.strip():
            raise HubError("ELEVATED_REASON_REQUIRED")
        ttl = validate_ttl_minutes(ttl_minutes)
        approval_id = secrets.token_urlsafe(12)
        record = {
            "approval_id": approval_id,
            "target": target,
            "scope": scope,
            "reason": reason.strip()[:MAX_REASON_CHARS],
            "ttl_minutes": ttl,
            "status": "pending_owner_approval",
            "created_at": _now(),
        }
        with self._lock:
            data = self._reload()
            self._gc(data)
            data.setdefault("pending", {})[approval_id] = record
            _save_json(self.config.path(ELEVATED_FILE), data)
        return {
            "approval_id": approval_id,
            "status": "pending_owner_approval",
            "approval_url": self.approval_url(approval_id),
            "target": target,
            "scope": scope,
            "ttl_minutes": ttl,
        }

    def matching_lease(self, target: str, scope: str) -> dict | None:
        with self._lock:
            data = self._reload()
            self._gc(data)
            now = _now()
            for lease in data.setdefault("leases", {}).values():
                if not isinstance(lease, dict):
                    continue
                if lease.get("target") == target and lease.get("scope") == scope and int(lease.get("expires_at", 0)) > now:
                    return dict(lease)
            _save_json(self.config.path(ELEVATED_FILE), data)
            return None

    def require_lease(self, target: str, scope: str) -> dict:
        lease = self.matching_lease(target, scope)
        if lease is None:
            raise HubError(
                "ELEVATED_APPROVAL_REQUIRED",
                status=403,
                extra={"approval_url": self.approval_url(), "status": "approval_required"},
            )
        return lease

    def approve(self, approval_id: str, ttl_minutes: int) -> dict:
        ttl = validate_ttl_minutes(ttl_minutes)
        with self._lock:
            data = self._reload()
            self._gc(data)
            pending = data.setdefault("pending", {})
            record = pending.get(approval_id)
            if not isinstance(record, dict) or record.get("status") != "pending_owner_approval":
                raise HubError("APPROVAL_NOT_FOUND", status=404)
            lease_id = secrets.token_urlsafe(12)
            now = _now()
            requested = record.get("ttl_minutes")
            if isinstance(requested, bool) or not isinstance(requested, int):
                requested = ttl
            lease = {
                "lease_id": lease_id,
                "approval_id": approval_id,
                "target": record["target"],
                "scope": record["scope"],
                "ttl_minutes": ttl,
                "requested_ttl_minutes": requested,
                "created_at": now,
                "expires_at": now + ttl * 60,
            }
            record["status"] = "approved"
            record["decided_at"] = now
            data.setdefault("leases", {})[lease_id] = lease
            pending.pop(approval_id, None)
            _save_json(self.config.path(ELEVATED_FILE), data)
            return lease

    def deny(self, approval_id: str) -> dict:
        with self._lock:
            data = self._reload()
            pending = data.setdefault("pending", {})
            record = pending.get(approval_id)
            if not isinstance(record, dict) or record.get("status") != "pending_owner_approval":
                raise HubError("APPROVAL_NOT_FOUND", status=404)
            record["status"] = "denied"
            record["decided_at"] = _now()
            pending.pop(approval_id, None)
            _save_json(self.config.path(ELEVATED_FILE), data)
            return {"approval_id": approval_id, "status": "denied"}

    def revoke_lease(self, lease_id: object) -> dict:
        if not isinstance(lease_id, str) or not lease_id or len(lease_id) > 128:
            raise HubError("LEASE_NOT_FOUND", status=404)
        if "/" in lease_id or "\\" in lease_id or ".." in lease_id:
            raise HubError("LEASE_NOT_FOUND", status=404)
        with self._lock:
            data = self._reload()
            self._gc(data)
            leases = data.setdefault("leases", {})
            lease = leases.get(lease_id)
            if not isinstance(lease, dict):
                raise HubError("LEASE_NOT_FOUND", status=404)
            leases.pop(lease_id, None)
            _save_json(self.config.path(ELEVATED_FILE), data)
            return {
                "lease_id": lease_id,
                "target": lease.get("target"),
                "scope": lease.get("scope"),
                "status": "revoked",
            }

    def revoke_all(self) -> int:
        with self._lock:
            data = self._reload()
            count = len(data.setdefault("leases", {}))
            data["leases"] = {}
            _save_json(self.config.path(ELEVATED_FILE), data)
            return count

    def pending_list(self) -> list[dict]:
        return list(self.status()["pending"])

    def active_leases(self) -> list[dict]:
        return list(self.status()["leases"])

    def _reload(self) -> dict:
        self._data = _load_json(self.config.path(ELEVATED_FILE), {"pending": {}, "leases": {}})
        self._data.setdefault("pending", {})
        self._data.setdefault("leases", {})
        return self._data

    def _gc(self, data: dict) -> None:
        now = _now()
        leases = data.setdefault("leases", {})
        expired = [key for key, lease in leases.items() if not isinstance(lease, dict) or int(lease.get("expires_at", 0)) <= now]
        for key in expired:
            leases.pop(key, None)
