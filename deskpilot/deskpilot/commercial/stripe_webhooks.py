"""Verified Stripe webhook ingestion and entitlement mapping. No live Stripe calls."""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Mapping

from deskpilot.commercial.entitlements import EntitlementEngine, EntitlementRecord, require_workspace_id
from deskpilot.commercial.plans import PlanCatalog
from deskpilot.errors import DeskPilotError

SUPPORTED_EVENTS = frozenset({
    "checkout.session.completed",
    "customer.subscription.created",
    "customer.subscription.updated",
    "customer.subscription.deleted",
    "invoice.payment_failed",
})
DEFAULT_TOLERANCE_SECONDS = 300
SUBSCRIPTION_STATUS_MAP = {
    "active": "active",
    "trialing": "trialing",
    "past_due": "past_due",
    "canceled": "canceled",
    "unpaid": "unpaid",
    "incomplete": "incomplete",
    "incomplete_expired": "incomplete_expired",
    "paused": "paused",
}


def compute_stripe_signature(payload: bytes, secret: str, timestamp: int) -> str:
    signed = f"{timestamp}.".encode("utf-8") + payload
    digest = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


def _parse_signature_header(header: str) -> tuple[int, tuple[str, ...]]:
    timestamp: int | None = None
    signatures: list[str] = []
    for part in header.split(","):
        key, _, value = part.strip().partition("=")
        if key == "t":
            if not value.isdigit():
                raise DeskPilotError("STRIPE_SIGNATURE_INVALID", status=400)
            timestamp = int(value)
        elif key == "v1" and value:
            signatures.append(value)
    if timestamp is None or not signatures:
        raise DeskPilotError("STRIPE_SIGNATURE_INVALID", status=400)
    return timestamp, tuple(signatures)


def verify_stripe_signature(
    payload: bytes,
    header: str | None,
    secret: str,
    *,
    now: int | None = None,
    tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS,
) -> int:
    if not secret:
        raise DeskPilotError("BILLING_WEBHOOK_UNCONFIGURED", status=503)
    if not isinstance(payload, (bytes, bytearray)):
        raise DeskPilotError("STRIPE_EVENT_INVALID", status=400)
    if not isinstance(header, str) or not header.strip():
        raise DeskPilotError("STRIPE_SIGNATURE_INVALID", status=400)
    timestamp, signatures = _parse_signature_header(header)
    current = int(time.time() if now is None else now)
    if abs(current - timestamp) > tolerance_seconds:
        raise DeskPilotError("STRIPE_SIGNATURE_EXPIRED", status=400)
    expected = compute_stripe_signature(bytes(payload), secret, timestamp).split("v1=", 1)[1]
    if not any(hmac.compare_digest(expected, candidate) for candidate in signatures):
        raise DeskPilotError("STRIPE_SIGNATURE_INVALID", status=400)
    return timestamp


def parse_stripe_event(payload: bytes) -> dict:
    try:
        event = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DeskPilotError("STRIPE_EVENT_INVALID", status=400) from exc
    if not isinstance(event, dict):
        raise DeskPilotError("STRIPE_EVENT_INVALID", status=400)
    event_id = event.get("id")
    event_type = event.get("type")
    created = event.get("created")
    data = event.get("data")
    if not isinstance(event_id, str) or not event_id:
        raise DeskPilotError("STRIPE_EVENT_INVALID", status=400)
    if not isinstance(event_type, str) or not event_type:
        raise DeskPilotError("STRIPE_EVENT_INVALID", status=400)
    if isinstance(created, bool) or not isinstance(created, int) or created < 0:
        raise DeskPilotError("STRIPE_EVENT_INVALID", status=400)
    if not isinstance(data, dict) or not isinstance(data.get("object"), dict):
        raise DeskPilotError("STRIPE_EVENT_INVALID", status=400)
    return event


def _metadata(obj: dict) -> dict[str, str]:
    raw = obj.get("metadata")
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise DeskPilotError("STRIPE_EVENT_INVALID", status=400)
    mapped: dict[str, str] = {}
    for key, value in raw.items():
        if isinstance(key, str) and isinstance(value, str) and value.strip():
            mapped[key] = value.strip()
    return mapped


def _first_price_sku(subscription: dict) -> str | None:
    items = subscription.get("items")
    if not isinstance(items, dict):
        return None
    data = items.get("data")
    if not isinstance(data, list) or not data:
        return None
    first = data[0]
    if not isinstance(first, dict):
        return None
    price = first.get("price")
    if not isinstance(price, dict):
        return None
    lookup = price.get("lookup_key")
    if isinstance(lookup, str) and lookup.strip():
        return lookup.strip()
    metadata = _metadata(price)
    sku = metadata.get("ldw_sku")
    return sku


def _workspace_and_sku(obj: dict, catalog: PlanCatalog) -> tuple[str, str]:
    metadata = _metadata(obj)
    workspace_id = metadata.get("workspace_id") or obj.get("client_reference_id")
    sku = metadata.get("ldw_sku") or _first_price_sku(obj)
    if not isinstance(workspace_id, str):
        raise DeskPilotError("STRIPE_WORKSPACE_UNMAPPED", status=400)
    workspace_id = require_workspace_id(workspace_id, code="STRIPE_WORKSPACE_UNMAPPED")
    if not isinstance(sku, str) or not sku:
        raise DeskPilotError("STRIPE_SKU_UNMAPPED", status=400)
    catalog.plan_for_sku(sku)
    return workspace_id, sku


def _period_end(obj: dict) -> int | None:
    value = obj.get("current_period_end")
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise DeskPilotError("STRIPE_EVENT_INVALID", status=400)
    return value


def _customer_id(obj: dict) -> str | None:
    value = obj.get("customer")
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise DeskPilotError("STRIPE_EVENT_INVALID", status=400)
    return value


def _subscription_id(obj: dict) -> str | None:
    if obj.get("object") == "subscription":
        value = obj.get("id")
    else:
        value = obj.get("subscription")
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise DeskPilotError("STRIPE_EVENT_INVALID", status=400)
    return value


class StripeWebhookProcessor:
    def __init__(
        self,
        *,
        engine: EntitlementEngine,
        webhook_secret: str,
        clock=None,
        tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS,
    ):
        self.engine = engine
        self.webhook_secret = webhook_secret
        self._clock = clock or (lambda: int(time.time()))
        self.tolerance_seconds = tolerance_seconds

    def ingest(self, payload: bytes, headers: Mapping[str, str]) -> dict:
        header = headers.get("stripe-signature") or headers.get("Stripe-Signature")
        verify_stripe_signature(
            payload,
            header,
            self.webhook_secret,
            now=int(self._clock()),
            tolerance_seconds=self.tolerance_seconds,
        )
        event = parse_stripe_event(payload)
        return self.apply_event(event)

    def apply_event(self, event: dict) -> dict:
        event_type = event["type"]
        if event_type not in SUPPORTED_EVENTS:
            return {
                "applied": False,
                "event_id": event["id"],
                "reason": "ignored",
                "type": event_type,
            }
        obj = event["data"]["object"]
        workspace_id, sku = self._resolve_mapping(event_type, obj)
        plan = self.engine.catalog.plan_for_sku(sku)
        current = self.engine.store.get(workspace_id)
        next_record = self._next_record(event_type, obj, workspace_id, plan.id, current)
        outcome = self.engine.store.apply_event(
            event_id=event["id"],
            event_created=event["created"],
            workspace_id=workspace_id,
            next_record=next_record,
        )
        stored = self.engine.store.get(workspace_id)
        return {
            "applied": outcome == "applied",
            "event_id": event["id"],
            "plan_id": stored.plan_id if stored else plan.id,
            "reason": outcome,
            "status": stored.status if stored else next_record.status,
            "type": event_type,
            "workspace_id": workspace_id,
        }

    def _resolve_mapping(self, event_type: str, obj: dict) -> tuple[str, str]:
        try:
            return _workspace_and_sku(obj, self.engine.catalog)
        except DeskPilotError:
            if event_type != "invoice.payment_failed":
                raise
        subscription_id = obj.get("subscription")
        customer_id = obj.get("customer")
        for record in self.engine.store.snapshot().values():
            if subscription_id and record.stripe_subscription_id == subscription_id:
                plan = self.engine.catalog.require_plan(record.plan_id)
                return record.workspace_id, plan.sku
            if customer_id and record.stripe_customer_id == customer_id:
                plan = self.engine.catalog.require_plan(record.plan_id)
                return record.workspace_id, plan.sku
        raise DeskPilotError("STRIPE_WORKSPACE_UNMAPPED", status=400)

    def _next_record(
        self,
        event_type: str,
        obj: dict,
        workspace_id: str,
        plan_id: str,
        current: EntitlementRecord | None,
    ) -> EntitlementRecord:
        customer_id = _customer_id(obj) or (current.stripe_customer_id if current else None)
        if event_type == "checkout.session.completed":
            status = "active"
            subscription_id = _subscription_id(obj) or (
                current.stripe_subscription_id if current else None
            )
            period_end = current.current_period_end if current else None
        elif event_type == "customer.subscription.deleted":
            status = "canceled"
            subscription_id = _subscription_id(obj) or (current.stripe_subscription_id if current else None)
            period_end = _period_end(obj) or (current.current_period_end if current else None)
        elif event_type == "invoice.payment_failed":
            status = "past_due"
            subscription_id = obj.get("subscription") if isinstance(obj.get("subscription"), str) else (
                current.stripe_subscription_id if current else None
            )
            period_end = current.current_period_end if current else None
            plan_id = current.plan_id if current else plan_id
        else:
            raw_status = obj.get("status")
            if not isinstance(raw_status, str) or raw_status not in SUBSCRIPTION_STATUS_MAP:
                raise DeskPilotError("STRIPE_EVENT_INVALID", status=400)
            status = SUBSCRIPTION_STATUS_MAP[raw_status]
            subscription_id = _subscription_id(obj) or (current.stripe_subscription_id if current else None)
            period_end = _period_end(obj)
        grace_until = None
        if status in {"past_due", "canceled"}:
            anchor = period_end if period_end is not None else int(self._clock())
            grace_until = anchor + self.engine.grace_period_seconds
        return EntitlementRecord(
            workspace_id=workspace_id,
            plan_id=plan_id,
            status=status,
            current_period_end=period_end,
            stripe_customer_id=customer_id,
            stripe_subscription_id=subscription_id if isinstance(subscription_id, str) else None,
            grace_until=grace_until,
        )
