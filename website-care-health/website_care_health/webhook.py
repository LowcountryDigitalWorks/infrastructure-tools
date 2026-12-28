"""Normalized webhook/event payload for Cron or GitHub Actions."""

from __future__ import annotations

from typing import Any

from .canonical import digest_json

EVENT_SCHEMA = "ldw.website-care-health.event.v1"


def build_webhook_event(report: dict[str, Any], source: str) -> dict[str, Any]:
    emitted = [alert for alert in report["alerts"] if alert["emit"]]
    body = {
        "schema": EVENT_SCHEMA,
        "event_type": "website_care.health.evaluated",
        "source": source,
        "generated_at": report["generated_at"],
        "client_id": report["client_id"],
        "site_id": report["site_id"],
        "period": report["period"],
        "overall_severity": report["overall_severity"],
        "report_digest": report["digest"],
        "new_alerts": emitted,
        "suppressed_alert_count": report["counts"]["suppressed_alerts"],
        "llm_calls": 0,
    }
    idempotency_key = digest_json(
        {
            "schema": "ldw.website-care-health.event-key.v1",
            "client_id": report["client_id"],
            "site_id": report["site_id"],
            "report_digest": report["digest"],
            "emitted_alert_keys": [alert["dedupe_key"] for alert in emitted],
        }
    )
    event = dict(body)
    event["idempotency_key"] = idempotency_key
    event["digest"] = digest_json(event)
    return event
