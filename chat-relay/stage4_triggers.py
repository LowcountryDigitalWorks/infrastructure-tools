"""Stage 4 v0 single trigger-owner registry and synthetic ingress filter.

Zero external dependencies. Reuses Stage 2/3 primitives:
- Single active trigger owner per responsibility (409 TRIGGER_OWNER_CONFLICT).
- Scheduled synthetic occurrence generator (explicit America/New_York DST-aware
  via stdlib zoneinfo, deterministic occurrence_id, misfire/catch-up policies,
  disable/cancel control).
- Event/email/webhook ingress filter with sender/event allowlists, idempotent
  event deduplication, and recursive-wake suppression.
- Keyed HMAC-SHA256 snapshot seal (fail-closed DURABLE_TAMPER).

Synthetic/public data only. No standing listener. No secrets in chat bridges.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from datetime import date, datetime, time as dtime, timedelta, timezone
from threading import RLock
from zoneinfo import ZoneInfo

from durable_mailbox import STATUS_NOTICE, DurableRefused
from relay import RelayError, reject_json_constant, role_name
from stage3_adapters import (
    EXCLUDED_PRINCIPALS,
    PrincipalBinding,
    _detect_recursive_wake_reason,
    default_participant_registry,
)

STAGE4_CONTRACT_VERSION = "v0"
DEFAULT_TIMEZONE = "America/New_York"
_STAGE4_KEY_DOMAIN = b"LDW/chat-relay/stage4/v0/snapshot-key"
_STAGE4_SNAPSHOT_DOMAIN = "LDW/chat-relay/stage4/v0/snapshot"

MISFIRE_POLICIES = frozenset({"SKIP", "FIRE_ONCE_LATEST", "CATCH_UP_ALL"})
EVENT_TYPES = frozenset({"email", "webhook", "event"})
SCHEDULE_STATES = frozenset({"ACTIVE", "DISABLED", "CANCELLED"})
OCCURRENCE_STATES = frozenset({"SCHEDULED", "MISFIRED_SKIPPED", "DUE", "CANCELLED"})

# Recommended read-only per-surface polling/trigger floors (seconds).
# Reflects verified platform caps without starting any standing listener.
RECOMMENDED_POLL_FLOORS_S: dict[str, dict[str, int | str | None]] = {
    "muse": {
        "min_safe_auth_poll_s": 300,
        "agent_cron_floor_s": 60,
        "unauth_hook_floor_s": 5,
        "note": "Free-plan weekly quota caveat; prefer >=5s signal.json ETag hook before waking an agent turn.",
    },
    "vesper": {
        "min_safe_auth_poll_s": 300,
        "agent_cron_floor_s": 60,
        "unauth_hook_floor_s": 5,
        "note": "Free-plan weekly quota caveat; prefer >=5s signal.json ETag hook before waking an agent turn.",
    },
    "gm-dot": {
        "min_safe_auth_poll_s": 3600,
        "agent_cron_floor_s": 3600,
        "unauth_hook_floor_s": None,
        "note": "Hourly America/New_York verified; 15m (900s) only after admission and measurement.",
    },
    "grokbot": {
        "min_safe_auth_poll_s": 900,
        "agent_cron_floor_s": 60,
        "unauth_hook_floor_s": None,
        "note": "Routine Webhook async 202 variant (whsec_ HMAC vs Cursor Bearer) unconfirmed.",
    },
    "codex": {
        "min_safe_auth_poll_s": 300,
        "agent_cron_floor_s": 300,
        "unauth_hook_floor_s": None,
        "note": "GH cron floor 5m; CI proof does not wake Codex.",
    },
    "gemini": {
        "min_safe_auth_poll_s": 3600,
        "agent_cron_floor_s": 3600,
        "unauth_hook_floor_s": None,
        "note": "Tool-invoked poll-only; no standing inbound relay wake.",
    },
}


def _non_empty_token(value: object, error_code: str) -> str:
    if type(value) is not str:
        raise RelayError(400, error_code)
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 128 or not cleaned.isascii():
        raise RelayError(400, error_code)
    if any(ch.isspace() for ch in cleaned):
        raise RelayError(400, error_code)
    return cleaned


def _deterministic_occurrence_id(
    responsibility_id: str, local_date: date, hour: int, minute: int, tz_name: str
) -> str:
    raw = f"{responsibility_id}|{local_date.isoformat()}|{hour:02d}:{minute:02d}|{tz_name}"
    digest = hashlib.sha256(raw.encode("ascii")).hexdigest()[:24]
    return f"occ-{digest}"


def resolve_local_schedule_instant(
    local_date: date, hour: int, minute: int, tz_name: str = DEFAULT_TIMEZONE
) -> tuple[datetime, str]:
    """Resolve a local wall clock time in tz_name to a UTC datetime with DST tag.

    - Spring-forward gap (nonexistent local time): deterministically shifts
      forward minute-by-minute to the first valid instant (SPRING_FORWARD_SHIFTED).
    - Fall-back overlap (ambiguous local time): deterministically selects
      fold=0 (first occurrence) (FALL_BACK_FIRST_FOLD).
    - Standard unique local time: EXACT.
    """
    tz = ZoneInfo(tz_name)
    naive = datetime.combine(local_date, dtime(hour=hour, minute=minute))
    cand0 = naive.replace(tzinfo=tz, fold=0)
    cand1 = naive.replace(tzinfo=tz, fold=1)
    utc0 = cand0.astimezone(timezone.utc)
    utc1 = cand1.astimezone(timezone.utc)
    roundtrip0 = utc0.astimezone(tz).replace(tzinfo=None)

    if roundtrip0 != naive:
        # Nonexistent local time in spring-forward gap.
        probe = naive
        for _ in range(180):
            probe += timedelta(minutes=1)
            p_cand = probe.replace(tzinfo=tz, fold=0)
            p_utc = p_cand.astimezone(timezone.utc)
            if p_utc.astimezone(tz).replace(tzinfo=None) == probe:
                return p_utc, "SPRING_FORWARD_SHIFTED"
        raise RelayError(400, "INVALID_LOCAL_TIME")

    if utc0 != utc1:
        return utc0, "FALL_BACK_FIRST_FOLD"

    return utc0, "EXACT"


@dataclass(frozen=True)
class TriggerOwnerRecord:
    responsibility_id: str
    owner_principal_id: str
    active: bool
    registered_at: float
    released_at: float | None = None
    reason: str = ""


class Stage4TriggerCoordinator:
    """Single trigger-owner registry, DST-aware schedule generator, and ingress filter."""

    def __init__(
        self,
        *,
        registry: dict[str, PrincipalBinding] | None = None,
        ingress_sender_allowlist: frozenset[str] | set[str] | None = None,
        ingress_event_allowlist: frozenset[str] | set[str] | None = None,
        master_secret: bytes | None = None,
        clock=None,
        event_ttl_s: float | None = None,
        max_events: int | None = None,
    ):
        self._registry = dict(
            registry if registry is not None else default_participant_registry()
        )
        self._ingress_senders = (
            frozenset(s.casefold() for s in ingress_sender_allowlist)
            if ingress_sender_allowlist is not None
            else frozenset(pid for pid, b in self._registry.items() if not b.excluded)
        )
        self._ingress_events = (
            frozenset(e.casefold() for e in ingress_event_allowlist)
            if ingress_event_allowlist is not None
            else EVENT_TYPES
        )
        secret = master_secret if master_secret is not None else b"stage4-v0-default-seal-key"
        self._mac_key = hmac.new(secret, _STAGE4_KEY_DOMAIN, hashlib.sha256).digest()
        self._clock = clock if clock is not None else time.time
        self._lock = RLock()
        self._owners: dict[str, dict] = {}
        self._schedules: dict[str, dict] = {}
        self._occurrences: dict[str, dict] = {}
        self._events: dict[str, dict] = {}
        if event_ttl_s is not None and (isinstance(event_ttl_s, bool) or event_ttl_s <= 0):
            raise RelayError(400, "INVALID_EVENT_TTL")
        if max_events is not None and (type(max_events) is not int or max_events < 1):
            raise RelayError(400, "INVALID_MAX_EVENTS")
        self._event_ttl_s = float(event_ttl_s) if event_ttl_s is not None else None
        self._max_events = max_events

    # --- Single Trigger-Owner Registry ---

    def claim_owner(
        self, responsibility_id: str, principal_id: str, *, reason: str = ""
    ) -> dict:
        rid = _non_empty_token(responsibility_id, "INVALID_RESPONSIBILITY_ID")
        pid = self._require_admitted_principal(principal_id)
        with self._lock:
            existing = self._owners.get(rid)
            if existing is not None and existing["active"]:
                if existing["owner_principal_id"] == pid:
                    return {**dict(existing), "duplicate": True}
                raise RelayError(409, "TRIGGER_OWNER_CONFLICT")
            now = float(self._clock())
            record = {
                "responsibility_id": rid,
                "owner_principal_id": pid,
                "active": True,
                "registered_at": now,
                "released_at": None,
                "reason": str(reason).strip()[:200],
            }
            self._owners[rid] = record
            return {**dict(record), "duplicate": False}

    def release_owner(
        self, responsibility_id: str, principal_id: str, *, reason: str = ""
    ) -> dict:
        rid = _non_empty_token(responsibility_id, "INVALID_RESPONSIBILITY_ID")
        pid = self._require_admitted_principal(principal_id)
        with self._lock:
            existing = self._owners.get(rid)
            if existing is None or not existing["active"]:
                raise RelayError(404, "TRIGGER_OWNER_NOT_ACTIVE")
            if existing["owner_principal_id"] != pid:
                raise RelayError(403, "TRIGGER_OWNER_MISMATCH")
            existing["active"] = False
            existing["released_at"] = float(self._clock())
            if reason:
                existing["reason"] = str(reason).strip()[:200]
            return dict(existing)

    def get_owner(self, responsibility_id: str) -> dict:
        rid = _non_empty_token(responsibility_id, "INVALID_RESPONSIBILITY_ID")
        with self._lock:
            existing = self._owners.get(rid)
            if existing is None:
                raise RelayError(404, "TRIGGER_OWNER_NOT_FOUND")
            return dict(existing)

    # --- Scheduled Synthetic Occurrence Generator ---

    def register_schedule(
        self,
        responsibility_id: str,
        owner_principal_id: str,
        *,
        hour: int,
        minute: int,
        tz_name: str = DEFAULT_TIMEZONE,
        misfire_policy: str = "SKIP",
        enabled: bool = True,
    ) -> dict:
        rid = _non_empty_token(responsibility_id, "INVALID_RESPONSIBILITY_ID")
        pid = self._require_admitted_principal(owner_principal_id)
        if type(hour) is not int or not 0 <= hour <= 23:
            raise RelayError(400, "INVALID_SCHEDULE_TIME")
        if type(minute) is not int or not 0 <= minute <= 59:
            raise RelayError(400, "INVALID_SCHEDULE_TIME")
        if tz_name != DEFAULT_TIMEZONE:
            # Verify valid IANA timezone via ZoneInfo even if overridden.
            ZoneInfo(tz_name)
        if misfire_policy not in MISFIRE_POLICIES:
            raise RelayError(400, "INVALID_MISFIRE_POLICY")
        if type(enabled) is not bool:
            raise RelayError(400, "INVALID_SCHEDULE_STATE")

        with self._lock:
            owner = self._owners.get(rid)
            if owner is None or not owner["active"] or owner["owner_principal_id"] != pid:
                raise RelayError(409, "TRIGGER_OWNER_REQUIRED")
            schedule = {
                "responsibility_id": rid,
                "owner_principal_id": pid,
                "hour": hour,
                "minute": minute,
                "tz_name": tz_name,
                "misfire_policy": misfire_policy,
                "state": "ACTIVE" if enabled else "DISABLED",
            }
            self._schedules[rid] = schedule
            return dict(schedule)

    def disable_schedule(self, responsibility_id: str, actor: str) -> dict:
        return self._set_schedule_state(responsibility_id, actor, "DISABLED")

    def cancel_schedule(self, responsibility_id: str, actor: str) -> dict:
        return self._set_schedule_state(responsibility_id, actor, "CANCELLED")

    def _set_schedule_state(self, responsibility_id: str, actor: str, state: str) -> dict:
        rid = _non_empty_token(responsibility_id, "INVALID_RESPONSIBILITY_ID")
        pid = self._require_admitted_principal(actor)
        with self._lock:
            schedule = self._schedules.get(rid)
            if schedule is None:
                raise RelayError(404, "SCHEDULE_NOT_FOUND")
            if schedule["owner_principal_id"] != pid:
                raise RelayError(403, "TRIGGER_OWNER_MISMATCH")
            schedule["state"] = state
            return dict(schedule)

    def generate_occurrences(
        self,
        responsibility_id: str,
        dates: list[date] | tuple[date, ...],
        *,
        now_utc: datetime | None = None,
    ) -> list[dict]:
        """Generate deterministic DST-aware synthetic occurrences for dates."""
        rid = _non_empty_token(responsibility_id, "INVALID_RESPONSIBILITY_ID")
        if now_utc is not None and now_utc.tzinfo is None:
            raise RelayError(400, "NAIVE_NOW_TIMESTAMP")
        with self._lock:
            schedule = self._schedules.get(rid)
            if schedule is None:
                raise RelayError(404, "SCHEDULE_NOT_FOUND")
            if schedule["state"] != "ACTIVE":
                return []

            results: list[dict] = []
            candidates: list[tuple[date, datetime, str, str]] = []
            for d in dates:
                if not isinstance(d, date) or isinstance(d, datetime):
                    raise RelayError(400, "INVALID_SCHEDULE_DATE")
                occ_id = _deterministic_occurrence_id(
                    rid, d, schedule["hour"], schedule["minute"], schedule["tz_name"]
                )
                scheduled_utc, dst_tag = resolve_local_schedule_instant(
                    d, schedule["hour"], schedule["minute"], schedule["tz_name"]
                )
                candidates.append((d, scheduled_utc, dst_tag, occ_id))

            policy = schedule["misfire_policy"]
            misfired_indices = [
                idx
                for idx, (_, sched_utc, _, _) in enumerate(candidates)
                if now_utc is not None and sched_utc < now_utc
            ]
            latest_misfired_idx = misfired_indices[-1] if misfired_indices else None

            for idx, (d, sched_utc, dst_tag, occ_id) in enumerate(candidates):
                existing = self._occurrences.get(occ_id)
                if existing is not None:
                    results.append({**dict(existing), "duplicate": True})
                    continue

                if now_utc is not None and sched_utc < now_utc:
                    if policy == "SKIP":
                        occ_state = "MISFIRED_SKIPPED"
                    elif policy == "FIRE_ONCE_LATEST":
                        occ_state = "DUE" if idx == latest_misfired_idx else "MISFIRED_SKIPPED"
                    else:
                        occ_state = "DUE"
                else:
                    occ_state = "SCHEDULED"

                occ = {
                    "occurrence_id": occ_id,
                    "responsibility_id": rid,
                    "owner_principal_id": schedule["owner_principal_id"],
                    "local_date": d.isoformat(),
                    "local_time": f"{schedule['hour']:02d}:{schedule['minute']:02d}",
                    "tz_name": schedule["tz_name"],
                    "scheduled_utc": sched_utc.isoformat(),
                    "dst_adjustment": dst_tag,
                    "misfire_policy": policy,
                    "state": occ_state,
                    "delivery_status": STATUS_NOTICE,
                }
                self._occurrences[occ_id] = occ
                results.append({**dict(occ), "duplicate": False})
            return results

    def cancel_occurrence(self, occurrence_id: str, actor: str) -> dict:
        oid = _non_empty_token(occurrence_id, "INVALID_OCCURRENCE_ID")
        pid = self._require_admitted_principal(actor)
        with self._lock:
            occ = self._occurrences.get(oid)
            if occ is None:
                raise RelayError(404, "OCCURRENCE_NOT_FOUND")
            if occ["owner_principal_id"] != pid:
                raise RelayError(403, "TRIGGER_OWNER_MISMATCH")
            occ["state"] = "CANCELLED"
            return dict(occ)

    # --- Event / Email / Webhook Ingress Filter ---

    def ingest_event(self, event: dict) -> dict:
        """Validate ingress event with allowlists, idempotency, and recursive-wake suppression."""
        if not isinstance(event, dict):
            raise RelayError(400, "INVALID_EVENT")
        required = {"event_id", "event_type", "sender", "target", "responsibility_id", "body"}
        allowed = required | {"reply_to", "is_edited", "requested_wake"}
        if set(event) - allowed or not (required <= set(event)):
            raise RelayError(400, "INVALID_EVENT")

        event_id = _non_empty_token(event["event_id"], "INVALID_EVENT_ID")
        event_type = event["event_type"]
        if type(event_type) is not str or event_type.casefold() not in EVENT_TYPES:
            raise RelayError(400, "INVALID_EVENT_TYPE")
        event_type_norm = event_type.casefold()
        if event_type_norm not in self._ingress_events:
            raise RelayError(403, "INGRESS_EVENT_DENIED")

        raw_sender = event["sender"]
        if type(raw_sender) is not str or not raw_sender.strip():
            raise RelayError(400, "INVALID_SENDER")
        sender_norm = raw_sender.strip().casefold()
        if sender_norm in EXCLUDED_PRINCIPALS:
            raise RelayError(403, "PRINCIPAL_EXCLUDED")
        if sender_norm not in self._ingress_senders:
            raise RelayError(403, "INGRESS_SENDER_DENIED")

        target = self._require_admitted_principal(event["target"])
        rid = _non_empty_token(event["responsibility_id"], "INVALID_RESPONSIBILITY_ID")
        body = event["body"]
        if type(body) is not str or not body:
            raise RelayError(400, "INVALID_BODY")
        reply_to = event.get("reply_to")
        if reply_to is not None and (type(reply_to) is not str or not reply_to.strip()):
            raise RelayError(400, "INVALID_REPLY_TO")
        is_edited = event.get("is_edited", False)
        requested_wake = event.get("requested_wake", False)
        if type(is_edited) is not bool or type(requested_wake) is not bool:
            raise RelayError(400, "INVALID_EVENT")

        fingerprint = {
            "event_type": event_type_norm,
            "sender": sender_norm,
            "target": target,
            "responsibility_id": rid,
            "body": body,
            "reply_to": reply_to,
            "is_edited": is_edited,
            "requested_wake": requested_wake,
        }

        with self._lock:
            now_ts = float(self._clock())
            fp_digest = hashlib.sha256(
                json.dumps(fingerprint, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
            ).hexdigest()
            existing = self._events.get(event_id)
            if existing is not None:
                same = existing.get("fingerprint_digest") == fp_digest
                if not same and "fingerprint" in existing:
                    same = existing["fingerprint"] == fingerprint
                if not same:
                    raise RelayError(409, "EVENT_ID_CONFLICT")
                return {**self._public_event(existing), "duplicate": True}

            if self._max_events is not None and len(self._events) >= self._max_events:
                self._prune_expired_events_locked(now_ts)
                while len(self._events) >= self._max_events:
                    oldest_id = min(self._events, key=lambda k: (self._events[k]["ingested_at"], k))
                    del self._events[oldest_id]

            recursive_reason = _detect_recursive_wake_reason(
                sender=sender_norm,
                target=target,
                body=body,
                reply_to=reply_to,
                is_edited=is_edited,
            )
            binding = self._registry[target]
            if not requested_wake:
                wake_decision = "PASSIVE_NO_WAKE_REQUESTED"
            elif recursive_reason is not None:
                wake_decision = f"SUPPRESSED_{recursive_reason}"
            elif binding.adapter_mode != "event_wake" or binding.wake_authority != "ADMITTED":
                wake_decision = "SUPPRESSED_NO_WAKE_AUTHORITY"
            else:
                wake_decision = "ADMITTED_WAKE_ELIGIBLE"

            record = {
                "event_id": event_id,
                "event_type": event_type_norm,
                "sender": sender_norm,
                "target": target,
                "responsibility_id": rid,
                "fingerprint": fingerprint,
                "fingerprint_digest": fp_digest,
                "wake_decision": wake_decision,
                "delivery_status": STATUS_NOTICE,
                "ingested_at": now_ts,
            }
            self._events[event_id] = record
            return {**self._public_event(record), "duplicate": False}

    def _prune_expired_events_locked(self, now_ts: float) -> int:
        if self._event_ttl_s is None:
            return 0
        cutoff = now_ts - self._event_ttl_s
        expired = [k for k, v in self._events.items() if v["ingested_at"] <= cutoff]
        for k in expired:
            del self._events[k]
        return len(expired)

    def prune_expired_events(self, *, now_ts: float | None = None) -> dict:
        """Drop dedupe entries strictly older than `event_ttl_s`."""
        with self._lock:
            now = float(self._clock()) if now_ts is None else float(now_ts)
            pruned = self._prune_expired_events_locked(now)
            return {"pruned": pruned, "remaining": len(self._events)}

    def save_dedupe_state(self, path) -> dict:
        """Atomically persist digest-only event dedupe state (zero bodies/secrets)."""
        from pathlib import Path
        from posix_open_safe import advisory_file_lock, atomic_write_bytes

        target = Path(path)
        with self._lock:
            now = float(self._clock())
            self._prune_expired_events_locked(now)
            entries = {
                eid: {
                    "event_id": rec["event_id"],
                    "event_type": rec["event_type"],
                    "sender": rec["sender"],
                    "target": rec["target"],
                    "responsibility_id": rec["responsibility_id"],
                    "fingerprint_digest": rec["fingerprint_digest"],
                    "wake_decision": rec["wake_decision"],
                    "delivery_status": rec["delivery_status"],
                    "ingested_at": rec["ingested_at"],
                }
                for eid, rec in sorted(self._events.items())
            }
            payload = json.dumps(
                {
                    "schema": "stage4-dedupe-v1",
                    "saved_at": now,
                    "entries": entries,
                },
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ) + "\n"
        lock_path = target.with_name(f"{target.name}.lock")
        with advisory_file_lock(lock_path):
            atomic_write_bytes(
                target,
                payload.encode("ascii"),
                mode=0o600,
                refuse_symlink=True,
                fsync_dir_after=True,
            )
        return {"saved": len(entries), "path": str(target)}

    def load_dedupe_state(self, path) -> dict:
        """Load digest-only event dedupe state from a `0600` regular file."""
        import os
        import stat
        from pathlib import Path

        target = Path(path)
        if not target.exists() and not target.is_symlink():
            return {"loaded": 0, "skipped_expired": 0}
        info = os.lstat(target)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise RelayError(400, "DEDUPE_PATH_REFUSED")
        data = json.loads(target.read_text(encoding="ascii"), parse_constant=reject_json_constant)
        if not isinstance(data, dict) or data.get("schema") != "stage4-dedupe-v1":
            raise RelayError(400, "INVALID_DEDUPE_STATE")
        entries = data.get("entries")
        if not isinstance(entries, dict):
            raise RelayError(400, "INVALID_DEDUPE_STATE")
        loaded = 0
        skipped_expired = 0
        with self._lock:
            now = float(self._clock())
            cutoff = (now - self._event_ttl_s) if self._event_ttl_s is not None else None
            for eid, rec in entries.items():
                if not isinstance(rec, dict) or rec.get("event_id") != eid:
                    raise RelayError(400, "INVALID_DEDUPE_STATE")
                if cutoff is not None and float(rec["ingested_at"]) <= cutoff:
                    skipped_expired += 1
                    continue
                self._events[eid] = dict(rec)
                loaded += 1
            if self._max_events is not None:
                while len(self._events) > self._max_events:
                    oldest_id = min(self._events, key=lambda k: (self._events[k]["ingested_at"], k))
                    del self._events[oldest_id]
        return {"loaded": loaded, "skipped_expired": skipped_expired}

    # --- HMAC-SHA256 Snapshot Seal ---

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "contract_version": STAGE4_CONTRACT_VERSION,
                "owners": {k: dict(v) for k, v in sorted(self._owners.items())},
                "schedules": {k: dict(v) for k, v in sorted(self._schedules.items())},
                "occurrences": {k: dict(v) for k, v in sorted(self._occurrences.items())},
                "events": {k: self._public_event(v) for k, v in sorted(self._events.items())},
            }

    def seal_snapshot(self, snapshot_data: dict | None = None) -> str:
        data = snapshot_data if snapshot_data is not None else self.snapshot()
        payload = json.dumps(
            {"domain": _STAGE4_SNAPSHOT_DOMAIN, "snapshot": data},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        return hmac.new(
            self._mac_key, payload.encode("ascii"), hashlib.sha256
        ).hexdigest()

    def verify_snapshot(self, expected_mac: str, snapshot_data: dict | None = None) -> None:
        if type(expected_mac) is not str or not expected_mac:
            raise DurableRefused("DURABLE_TAMPER")
        actual = self.seal_snapshot(snapshot_data)
        if not hmac.compare_digest(actual, expected_mac):
            raise DurableRefused("DURABLE_TAMPER")

    # --- Helpers ---

    def _require_admitted_principal(self, principal_id: object) -> str:
        pid = role_name(principal_id)
        if pid in EXCLUDED_PRINCIPALS:
            raise RelayError(403, "PRINCIPAL_EXCLUDED")
        binding = self._registry.get(pid)
        if binding is None:
            raise RelayError(403, "ROLE_NOT_REGISTERED")
        if binding.excluded:
            raise RelayError(403, "PRINCIPAL_EXCLUDED")
        return pid

    @staticmethod
    def _public_event(record: dict) -> dict:
        return {
            "event_id": record["event_id"],
            "event_type": record["event_type"],
            "sender": record["sender"],
            "target": record["target"],
            "responsibility_id": record["responsibility_id"],
            "wake_decision": record["wake_decision"],
            "delivery_status": record["delivery_status"],
            "ingested_at": record["ingested_at"],
        }


def evaluate_signal_hook_hint(
    snapshot: dict,
    *,
    room_id: str,
    last_seen_seq: int = 0,
    last_seen_etag: str | None = None,
) -> dict:
    """Evaluate a payload-free `signal.json` snapshot for a lightweight hook.

    Never starts a standing listener and never grants wake authority; callers
    use `should_poll` to decide whether to invoke a poll-only read turn.
    """
    from event_signal import should_wake_from_signal

    etag_changed = (last_seen_etag is None) or (
        isinstance(snapshot, dict) and snapshot.get("etag") != last_seen_etag
    )
    should_poll = should_wake_from_signal(last_seen_seq, snapshot, room_id) and etag_changed
    rooms = snapshot.get("rooms", {}) if isinstance(snapshot, dict) else {}
    room_entry = rooms.get(room_id) if isinstance(rooms, dict) else None
    seq = int(room_entry["seq"]) if isinstance(room_entry, dict) and "seq" in room_entry else 0
    return {
        "room_id": room_id,
        "seq": seq,
        "etag": snapshot.get("etag") if isinstance(snapshot, dict) else None,
        "should_poll": bool(should_poll),
        "reason": "SEQ_ADVANCED" if should_poll else "UNCHANGED_OR_ABSENT",
        "wake_authority": "NONE",
    }
