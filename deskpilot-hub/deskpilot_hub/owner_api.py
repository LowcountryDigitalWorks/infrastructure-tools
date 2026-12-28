"""Owner-only JSON API for the v0.4 console."""
from __future__ import annotations

from typing import Any

from deskpilot_hub import __version__
from deskpilot_hub.elevated import ElevatedStore
from deskpilot_hub.errors import HubError
from deskpilot_hub.last_seen import LastSeenStore
from deskpilot_hub.targets import TargetRegistry, dispatch_operation, fleet_status, probe_health

SAFE_CHECKS = frozenset({"health", "canary"})


def _lease_counts(elevated: ElevatedStore) -> dict[str, int]:
    counts: dict[str, int] = {}
    for lease in elevated.active_leases():
        name = lease.get("target")
        if isinstance(name, str) and name:
            counts[name] = counts.get(name, 0) + 1
    return counts


def target_row(
    registry: TargetRegistry,
    elevated: ElevatedStore,
    last_seen: LastSeenStore,
    name: str,
) -> dict[str, Any]:
    target = registry.get(name)
    health = probe_health(target, last_seen)
    version = health.get("version") if isinstance(health.get("version"), str) else None
    return {
        "name": target.name,
        "tailscale_host": target.tailscale_host,
        "enabled": target.enabled,
        "capabilities": list(target.capabilities),
        "write_enabled": "write" in target.capabilities,
        "reachable": bool(health.get("reachable")),
        "status": fleet_status(target, health),
        "health": health,
        "platform": health.get("platform"),
        "host": health.get("host"),
        "version": version,
        "arch": health.get("arch"),
        "allowed_read_roots": health.get("allowed_read_roots"),
        "latency_ms": health.get("latency_ms"),
        "last_seen": health.get("last_seen") if health.get("last_seen") is not None else last_seen.get(target.name),
        "leases": _lease_counts(elevated).get(target.name, 0),
        "version_skew": bool(version and version != __version__),
        "hub_version": __version__,
    }


def fleet_snapshot(
    registry: TargetRegistry,
    elevated: ElevatedStore,
    last_seen: LastSeenStore,
) -> dict[str, Any]:
    counts = _lease_counts(elevated)
    targets = []
    for target in registry.list_targets():
        health = probe_health(target, last_seen)
        version = health.get("version") if isinstance(health.get("version"), str) else None
        targets.append({
            "name": target.name,
            "tailscale_host": target.tailscale_host,
            "enabled": target.enabled,
            "capabilities": list(target.capabilities),
            "write_enabled": "write" in target.capabilities,
            "reachable": bool(health.get("reachable")),
            "status": fleet_status(target, health),
            "health": health,
            "platform": health.get("platform"),
            "host": health.get("host"),
            "version": version,
            "arch": health.get("arch"),
            "allowed_read_roots": health.get("allowed_read_roots"),
            "latency_ms": health.get("latency_ms"),
            "last_seen": health.get("last_seen") if health.get("last_seen") is not None else last_seen.get(target.name),
            "leases": counts.get(target.name, 0),
            "version_skew": bool(version and version != __version__),
        })
    pending = elevated.pending_list()
    return {
        "hub_version": __version__,
        "targets": targets,
        "pending_approvals": len(pending),
        "active_leases": len(elevated.active_leases()),
    }


def run_safe_check(
    registry: TargetRegistry,
    last_seen: LastSeenStore,
    name: str,
    check: str,
) -> dict[str, Any]:
    if check not in SAFE_CHECKS:
        raise HubError("CHECK_NOT_ALLOWED", "Only no-lease read-only health and canary checks are available.", status=403)
    target = registry.get(name)
    if check == "health":
        health = probe_health(target, last_seen)
        return {
            "check": "health",
            "target": target.name,
            "ok": bool(health.get("reachable")),
            "result": health,
        }
    result = dispatch_operation(target, "run_fixed_canary", {})
    return {
        "check": "canary",
        "target": target.name,
        "ok": result.get("state") == "CANARY_OK",
        "result": result,
    }
