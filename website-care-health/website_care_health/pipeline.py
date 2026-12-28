"""End-to-end deterministic Website Care health pipeline."""

from __future__ import annotations

from typing import Any

from .policy import evaluate_snapshot
from .report import build_report, render_markdown
from .schemas import normalize_input
from .webhook import build_webhook_event


def run_pipeline(raw_input: dict[str, Any]) -> dict[str, Any]:
    snapshot = normalize_input(raw_input)
    evaluation = evaluate_snapshot(snapshot)
    report = build_report(snapshot, evaluation)
    markdown = render_markdown(report)
    webhook = build_webhook_event(report, snapshot["source"])
    next_alert_keys = sorted(
        {alert["dedupe_key"] for alert in evaluation["alerts"]}
        | set(snapshot["previous_alert_keys"])
    )
    return {
        "snapshot": snapshot,
        "evaluation": evaluation,
        "report": report,
        "markdown": markdown,
        "webhook": webhook,
        "next_alert_keys": next_alert_keys,
    }
