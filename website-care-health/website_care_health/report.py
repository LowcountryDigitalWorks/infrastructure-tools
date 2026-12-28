"""Client-ready JSON and Markdown Website Care health reports."""

from __future__ import annotations

from typing import Any

from .canonical import digest_json
from .schemas import INPUT_SCHEMA

REPORT_SCHEMA = "ldw.website-care-health.report.v1"


def build_report(snapshot: dict[str, Any], evaluation: dict[str, Any]) -> dict[str, Any]:
    body = {
        "schema": REPORT_SCHEMA,
        "input_schema": INPUT_SCHEMA,
        "generated_at": snapshot["observed_at"],
        "period": snapshot["period"],
        "client_id": snapshot["client_id"],
        "client_name": snapshot["client_name"],
        "site_id": snapshot["site_id"],
        "site_url": snapshot.get("site_url"),
        "overall_severity": evaluation["overall_severity"],
        "policy": evaluation["policy"],
        "counts": {
            "http_probes": len(snapshot["http_probes"]),
            "tls_checks": len(snapshot["tls_checks"]),
            "dns_snapshots": len(snapshot["dns_snapshots"]),
            "findings": len(evaluation["findings"]),
            "new_alerts": evaluation["new_alert_count"],
            "suppressed_alerts": evaluation["suppressed_alert_count"],
        },
        "http_probes": snapshot["http_probes"],
        "tls_checks": snapshot["tls_checks"],
        "dns_snapshots": snapshot["dns_snapshots"],
        "domscan": snapshot.get("domscan"),
        "zerorank": snapshot.get("zerorank"),
        "findings": evaluation["findings"],
        "alerts": evaluation["alerts"],
        "llm_calls": 0,
        "network_calls": 0,
    }
    digest = digest_json(body)
    report = dict(body)
    report["digest"] = digest
    return report


def _md_escape(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(report: dict[str, Any]) -> str:
    period_label = "Monthly" if report["period"] == "monthly" else "Weekly"
    lines = [
        f"# {period_label} Website Care & SEO Health Summary",
        "",
        f"- Client: {_md_escape(report['client_name'])} (`{_md_escape(report['client_id'])}`)",
        f"- Site: `{_md_escape(report['site_id'])}`",
        f"- Observed at: `{_md_escape(report['generated_at'])}`",
        f"- Overall status: **{_md_escape(report['overall_severity'])}**",
        f"- Report digest (SHA-256): `{_md_escape(report['digest'])}`",
        f"- New alerts: {report['counts']['new_alerts']}",
        f"- Suppressed duplicate alerts: {report['counts']['suppressed_alerts']}",
        "",
        "## HTTP availability",
        "",
    ]
    if report["http_probes"]:
        lines.extend(
            [
                "| URL | Status | Latency (ms) | Baseline (ms) |",
                "| --- | ---: | ---: | ---: |",
            ]
        )
        for probe in report["http_probes"]:
            latency = "" if probe["latency_ms"] is None else f"{probe['latency_ms']:.0f}"
            baseline = (
                ""
                if probe["baseline_latency_ms"] is None
                else f"{probe['baseline_latency_ms']:.0f}"
            )
            lines.append(
                f"| {_md_escape(probe['url'])} | {probe['status_code']} | {latency} | {baseline} |"
            )
    else:
        lines.append("No HTTP probes were supplied.")
    lines.extend(["", "## TLS certificates", ""])
    if report["tls_checks"]:
        lines.extend(
            [
                "| Host | Expires | Days remaining |",
                "| --- | --- | ---: |",
            ]
        )
        for check in report["tls_checks"]:
            lines.append(
                f"| {_md_escape(check['host'])} | `{_md_escape(check['expires_at'])}` | {check['days_remaining']} |"
            )
    else:
        lines.append("No TLS checks were supplied.")
    lines.extend(["", "## DNS", ""])
    if report["dns_snapshots"]:
        for dns in report["dns_snapshots"]:
            current = dns["current"]
            lines.append(f"### {_md_escape(dns['domain'])}")
            lines.append("")
            lines.append(f"- A: {', '.join(current['A']) or '(none)'}")
            lines.append(f"- AAAA: {', '.join(current['AAAA']) or '(none)'}")
            lines.append(f"- CNAME: {', '.join(current['CNAME']) or '(none)'}")
            lines.append(f"- MX: {', '.join(current['MX']) or '(none)'}")
            lines.append(f"- SPF: {_md_escape(current['SPF']) or '(missing)'}")
            lines.append(f"- DMARC: {_md_escape(current['DMARC']) or '(missing)'}")
            lines.append("")
    else:
        lines.append("No DNS snapshots were supplied.")
        lines.append("")
    lines.extend(["## DomScan", ""])
    if report.get("domscan"):
        domscan = report["domscan"]
        previous = domscan.get("previous_security_score")
        lines.append(f"- Domain: `{_md_escape(domscan['domain'])}`")
        lines.append(f"- Security score: {domscan['security_score']}")
        if previous is not None:
            lines.append(f"- Previous security score: {previous}")
        if domscan.get("grade"):
            lines.append(f"- Grade: {_md_escape(domscan['grade'])}")
        lines.append("")
    else:
        lines.append("No DomScan export was supplied.")
        lines.append("")
    lines.extend(["## ZeroRank", ""])
    if report.get("zerorank"):
        lines.extend(
            [
                "| Keyword | Rank | Previous |",
                "| --- | ---: | ---: |",
            ]
        )
        for row in report["zerorank"]["keywords"]:
            rank = "" if row["rank"] is None else str(row["rank"])
            previous = "" if row["previous_rank"] is None else str(row["previous_rank"])
            lines.append(
                f"| {_md_escape(row['keyword'])} | {rank} | {previous} |"
            )
        lines.append("")
    else:
        lines.append("No ZeroRank export was supplied.")
        lines.append("")
    lines.extend(["## Findings", ""])
    if report["findings"]:
        lines.extend(
            [
                "| Severity | Code | Subject | Summary |",
                "| --- | --- | --- | --- |",
            ]
        )
        for finding in report["findings"]:
            lines.append(
                "| {severity} | `{code}` | {subject} | {summary} |".format(
                    severity=_md_escape(finding["severity"]),
                    code=_md_escape(finding["code"]),
                    subject=_md_escape(finding["subject"]),
                    summary=_md_escape(finding["summary"]),
                )
            )
    else:
        lines.append("No policy findings. Site health is within configured thresholds.")
    lines.extend(
        [
            "",
            "## Delivery notes",
            "",
            "- This summary is generated by a deterministic policy engine.",
            "- Repeated runs reuse the same alert dedupe keys and do not emit duplicate alerts.",
            "- Suitable for client delivery or GitHub / Formaloo / t0ggles intake after operator review.",
            "",
        ]
    )
    return "\n".join(lines)
