"""Stripe webhook verification, mapping, and out-of-order protection. Offline only."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from deskpilot.commercial.entitlements import EntitlementEngine, load_entitlement_store
from deskpilot.commercial.plans import load_plan_catalog
from deskpilot.commercial.stripe_portal import build_customer_portal_session_request
from deskpilot.commercial.stripe_webhooks import (
    StripeWebhookProcessor,
    compute_stripe_signature,
    verify_stripe_signature,
)
from deskpilot.errors import DeskPilotError
from conftest import frozen_clock

ROOT = Path(__file__).resolve().parents[1]
NOW = 1_700_000_000
SECRET = "whsec_test_deskpilot_offline"
PLANS = load_plan_catalog(ROOT / "config" / "plans.example.json")


def _processor(store=None, *, now: int = NOW) -> StripeWebhookProcessor:
    engine = EntitlementEngine(
        catalog=PLANS,
        store=store or load_entitlement_store({"entitlements": []}),
        mode="commercial",
        clock=frozen_clock(now),
        grace_period_seconds=100,
    )
    return StripeWebhookProcessor(engine=engine, webhook_secret=SECRET, clock=frozen_clock(now))


def _event(event_id: str, event_type: str, obj: dict, *, created: int = NOW) -> dict:
    return {
        "id": event_id,
        "object": "event",
        "type": event_type,
        "created": created,
        "data": {"object": obj},
    }


def _signed(event: dict, *, now: int = NOW) -> tuple[bytes, dict[str, str]]:
    payload = json.dumps(event, separators=(",", ":"), sort_keys=True).encode("utf-8")
    header = compute_stripe_signature(payload, SECRET, now)
    return payload, {"Stripe-Signature": header}


def _subscription(**overrides) -> dict:
    payload = {
        "id": "sub_123",
        "object": "subscription",
        "customer": "cus_123456",
        "status": "active",
        "current_period_end": NOW + 5000,
        "metadata": {"workspace_id": "tenant-a", "ldw_sku": "founding-customer-50"},
        "items": {"data": [{"price": {"lookup_key": "founding-customer-50"}}]},
    }
    payload.update(overrides)
    return payload


def test_signature_verification_accepts_valid_header_and_rejects_tampering():
    payload = b'{"id":"evt_1"}'
    header = compute_stripe_signature(payload, SECRET, NOW)
    assert verify_stripe_signature(payload, header, SECRET, now=NOW) == NOW
    with pytest.raises(DeskPilotError) as bad:
        verify_stripe_signature(payload + b" ", header, SECRET, now=NOW)
    assert bad.value.code == "STRIPE_SIGNATURE_INVALID"
    with pytest.raises(DeskPilotError) as expired:
        verify_stripe_signature(payload, header, SECRET, now=NOW + 1000)
    assert expired.value.code == "STRIPE_SIGNATURE_EXPIRED"


def test_checkout_and_subscription_events_map_workspace_and_sku():
    processor = _processor()
    checkout = _event("evt_checkout", "checkout.session.completed", {
        "id": "cs_123",
        "object": "checkout.session",
        "customer": "cus_123456",
        "subscription": "sub_123",
        "client_reference_id": "tenant-a",
        "metadata": {"workspace_id": "tenant-a", "ldw_sku": "founding-customer-50"},
    })
    payload, headers = _signed(checkout)
    result = processor.ingest(payload, headers)
    assert result["applied"] is True
    record = processor.engine.store.get("tenant-a")
    assert record is not None
    assert record.plan_id == "founding"
    assert record.status == "active"
    processor.engine.require_access("tenant-a")

    updated = _event("evt_updated", "customer.subscription.updated", _subscription(status="past_due"), created=NOW + 10)
    payload, headers = _signed(updated, now=NOW)
    mapped = processor.ingest(payload, headers)
    assert mapped["status"] == "past_due"
    assert processor.engine.evaluate("tenant-a").reason == "grace"


def test_duplicate_and_out_of_order_events_do_not_roll_state_backward():
    processor = _processor()
    created = _event("evt_created", "customer.subscription.created", _subscription(), created=NOW + 20)
    payload, headers = _signed(created)
    assert processor.ingest(payload, headers)["reason"] == "applied"

    duplicate = processor.ingest(payload, headers)
    assert duplicate["applied"] is False
    assert duplicate["reason"] == "duplicate"

    stale = _event(
        "evt_stale",
        "customer.subscription.updated",
        _subscription(status="canceled"),
        created=NOW + 5,
    )
    stale_payload, stale_headers = _signed(stale)
    stale_result = processor.ingest(stale_payload, stale_headers)
    assert stale_result["reason"] == "stale"
    record = processor.engine.store.get("tenant-a")
    assert record is not None
    assert record.status == "active"
    assert record.last_event_id == "evt_created"


def test_payment_failed_and_subscription_deleted_enter_grace_then_fail_closed():
    processor = _processor()
    created = _event("evt_created", "customer.subscription.created", _subscription(), created=NOW)
    processor.ingest(*_signed(created))

    failed = _event("evt_failed", "invoice.payment_failed", {
        "id": "in_123",
        "object": "invoice",
        "customer": "cus_123456",
        "subscription": "sub_123",
        "metadata": {"workspace_id": "tenant-a", "ldw_sku": "founding-customer-50"},
    }, created=NOW + 1)
    processor.ingest(*_signed(failed))
    assert processor.engine.store.get("tenant-a").status == "past_due"
    assert processor.engine.require_access("tenant-a").reason == "grace"

    deleted = _event(
        "evt_deleted",
        "customer.subscription.deleted",
        _subscription(status="canceled"),
        created=NOW + 2,
    )
    processor.ingest(*_signed(deleted))
    record = processor.engine.store.get("tenant-a")
    assert record.status == "canceled"

    later = EntitlementEngine(
        catalog=PLANS,
        store=processor.engine.store,
        mode="commercial",
        clock=frozen_clock(NOW + 6000),
        grace_period_seconds=100,
    )
    with pytest.raises(DeskPilotError) as canceled:
        later.require_access("tenant-a")
    assert canceled.value.code == "ENTITLEMENT_CANCELED"


def test_customer_portal_helper_builds_typed_request_without_network():
    request = build_customer_portal_session_request(
        customer_id="cus_123456",
        return_url="https://deskpilot.example.test/billing/return",
        configuration_id="bpc_123456",
    )
    payload = request.as_dict()
    assert payload["method"] == "POST"
    assert payload["url"] == "https://api.stripe.com/v1/billing_portal/sessions"
    assert payload["body"]["customer"] == "cus_123456"
    assert "secret" not in json.dumps(payload).lower()
    with pytest.raises(DeskPilotError) as bad:
        build_customer_portal_session_request(customer_id="not-a-customer", return_url="https://deskpilot.example.test/")
    assert bad.value.code == "PORTAL_CUSTOMER_INVALID"
