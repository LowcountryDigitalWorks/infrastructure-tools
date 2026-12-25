"""Deterministic Website Care policy, severity, and alert-key engine."""

from __future__ import annotations

from typing import Any

from .canonical import digest_json

SEVERITIES = ("OK", "WARN", "CRITICAL")
SEVERITY_RANK = {"OK": 0, "WARN": 1, "CRITICAL": 2}

DEFAULT_POLICY: dict[str, Any] = {
    "ssl_warn_days": 21,
    "ssl_critical_days": 7,
    "http_success_min": 200,
    "http_success_max": 299,
    "latency_warn_ms": 2000.0,
    "latency_critical_ms": 5000.0,
    "latency_regression_warn_ratio": 1.5,
    "latency_regression_critical_ratio": 3.0,
    "latency_regression_min_delta_ms": 250.0,
    "domscan_warn_drop": 5.0,
    "domscan_critical_drop": 15.0,
    "domscan_warn_score": 70.0,
    "domscan_critical_score": 50.0,
    "zerorank_warn_drop": 3,
    "zerorank_critical_drop": 10,
    "zerorank_top_n": 10,
    "require_spf": True,
    "require_dmarc": True,
    "dns_drift_severity": "WARN",
}


def merge_policy(overrides: dict[str, Any] | None) -> dict[str, Any]:
    policy = dict(DEFAULT_POLICY)
    if not overrides:
        return policy
    for key, value in overrides.items():
        if key not in DEFAULT_POLICY:
            continue
        expected = DEFAULT_POLICY[key]
        if isinstance(expected, bool):
            if isinstance(value, bool):
                policy[key] = value
            continue
        if isinstance(expected, int) and not isinstance(expected, bool):
            if isinstance(value, int) and not isinstance(value, bool):
                policy[key] = value
            continue
        if isinstance(expected, float):
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                policy[key] = float(value)
            continue
        if isinstance(expected, str) and isinstance(value, str):
            policy[key] = value
    if policy["ssl_critical_days"] > policy["ssl_warn_days"]:
        policy["ssl_critical_days"] = policy["ssl_warn_days"]
    if policy["dns_drift_severity"] not in ("WARN", "CRITICAL"):
        policy["dns_drift_severity"] = "WARN"
    return policy


def max_severity(values: list[str]) -> str:
    rank = 0
    for value in values:
        rank = max(rank, SEVERITY_RANK.get(value, 0))
    for name, item_rank in SEVERITY_RANK.items():
        if item_rank == rank:
            return name
    return "OK"


def alert_dedupe_key(
    *,
    client_id: str,
    site_id: str,
    code: str,
    subject: str,
    severity: str,
) -> str:
    material = {
        "schema": "ldw.website-care-health.alert-key.v1",
        "client_id": client_id,
        "site_id": site_id,
        "code": code,
        "subject": subject,
        "severity": severity,
    }
    return digest_json(material)


def _finding(
    *,
    code: str,
    severity: str,
    subject: str,
    summary: str,
    details: dict[str, Any],
    client_id: str,
    site_id: str,
) -> dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "subject": subject,
        "summary": summary,
        "details": details,
        "dedupe_key": alert_dedupe_key(
            client_id=client_id,
            site_id=site_id,
            code=code,
            subject=subject,
            severity=severity,
        ),
    }


def evaluate_http(snapshot: dict[str, Any], policy: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    client_id = snapshot["client_id"]
    site_id = snapshot["site_id"]
    for probe in snapshot["http_probes"]:
        url = probe["url"]
        status = probe["status_code"]
        if probe.get("error") or status < policy["http_success_min"] or status > policy["http_success_max"]:
            severity = "CRITICAL" if status == 0 or status >= 400 or probe.get("error") else "WARN"
            findings.append(
                _finding(
                    code="HTTP_NON_2XX",
                    severity=severity,
                    subject=url,
                    summary=f"HTTP probe for {url} returned {status}",
                    details={
                        "url": url,
                        "status_code": status,
                        "error": probe.get("error"),
                    },
                    client_id=client_id,
                    site_id=site_id,
                )
            )
        latency = probe.get("latency_ms")
        if latency is None:
            continue
        if latency >= policy["latency_critical_ms"]:
            findings.append(
                _finding(
                    code="HTTP_LATENCY_ABSOLUTE",
                    severity="CRITICAL",
                    subject=url,
                    summary=f"HTTP latency for {url} is {latency:.0f} ms",
                    details={"url": url, "latency_ms": latency},
                    client_id=client_id,
                    site_id=site_id,
                )
            )
        elif latency >= policy["latency_warn_ms"]:
            findings.append(
                _finding(
                    code="HTTP_LATENCY_ABSOLUTE",
                    severity="WARN",
                    subject=url,
                    summary=f"HTTP latency for {url} is {latency:.0f} ms",
                    details={"url": url, "latency_ms": latency},
                    client_id=client_id,
                    site_id=site_id,
                )
            )
        baseline = probe.get("baseline_latency_ms")
        if baseline is None or baseline <= 0:
            continue
        delta = latency - baseline
        if delta < policy["latency_regression_min_delta_ms"]:
            continue
        ratio = latency / baseline
        if ratio >= policy["latency_regression_critical_ratio"]:
            severity = "CRITICAL"
        elif ratio >= policy["latency_regression_warn_ratio"]:
            severity = "WARN"
        else:
            continue
        findings.append(
            _finding(
                code="HTTP_LATENCY_REGRESSION",
                severity=severity,
                subject=url,
                summary=f"HTTP latency for {url} regressed from {baseline:.0f} ms to {latency:.0f} ms",
                details={
                    "url": url,
                    "latency_ms": latency,
                    "baseline_latency_ms": baseline,
                    "ratio": round(ratio, 4),
                },
                client_id=client_id,
                site_id=site_id,
            )
        )
    return findings


def evaluate_tls(snapshot: dict[str, Any], policy: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for check in snapshot["tls_checks"]:
        days = check["days_remaining"]
        host = check["host"]
        if days < 0:
            code = "TLS_EXPIRED"
            severity = "CRITICAL"
            summary = f"TLS certificate for {host} expired {abs(days)} day(s) ago"
        elif days <= policy["ssl_critical_days"]:
            code = "TLS_EXPIRY_CRITICAL"
            severity = "CRITICAL"
            summary = f"TLS certificate for {host} expires in {days} day(s)"
        elif days <= policy["ssl_warn_days"]:
            code = "TLS_EXPIRY_WARN"
            severity = "WARN"
            summary = f"TLS certificate for {host} expires in {days} day(s)"
        else:
            continue
        findings.append(
            _finding(
                code=code,
                severity=severity,
                subject=host,
                summary=summary,
                details={
                    "host": host,
                    "expires_at": check["expires_at"],
                    "days_remaining": days,
                    "issuer": check.get("issuer"),
                },
                client_id=snapshot["client_id"],
                site_id=snapshot["site_id"],
            )
        )
    return findings


def _record_delta(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    changed: dict[str, Any] = {}
    for record_type in ("A", "AAAA", "CNAME", "MX", "TXT", "SPF", "DMARC"):
        before = previous.get(record_type)
        after = current.get(record_type)
        if before != after:
            changed[record_type] = {"previous": before, "current": after}
    return changed


def evaluate_dns(snapshot: dict[str, Any], policy: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    client_id = snapshot["client_id"]
    site_id = snapshot["site_id"]
    for dns in snapshot["dns_snapshots"]:
        domain = dns["domain"]
        current = dns["current"]
        if policy["require_spf"] and not current.get("SPF"):
            findings.append(
                _finding(
                    code="DNS_MISSING_SPF",
                    severity="WARN",
                    subject=domain,
                    summary=f"SPF record missing for {domain}",
                    details={"domain": domain},
                    client_id=client_id,
                    site_id=site_id,
                )
            )
        if policy["require_dmarc"] and not current.get("DMARC"):
            findings.append(
                _finding(
                    code="DNS_MISSING_DMARC",
                    severity="WARN",
                    subject=domain,
                    summary=f"DMARC record missing for {domain}",
                    details={"domain": domain},
                    client_id=client_id,
                    site_id=site_id,
                )
            )
        previous = dns.get("previous")
        if previous is None:
            continue
        delta = _record_delta(previous, current)
        if not delta:
            continue
        findings.append(
            _finding(
                code="DNS_DRIFT",
                severity=policy["dns_drift_severity"],
                subject=domain,
                summary=f"DNS records drifted for {domain}: {', '.join(sorted(delta))}",
                details={"domain": domain, "changed": delta},
                client_id=client_id,
                site_id=site_id,
            )
        )
    return findings


def evaluate_domscan(snapshot: dict[str, Any], policy: dict[str, Any]) -> list[dict[str, Any]]:
    export = snapshot.get("domscan")
    if not export:
        return []
    findings: list[dict[str, Any]] = []
    score = float(export["security_score"])
    domain = export["domain"]
    client_id = snapshot["client_id"]
    site_id = snapshot["site_id"]
    if score < policy["domscan_critical_score"]:
        findings.append(
            _finding(
                code="DOMSCAN_SCORE_LOW",
                severity="CRITICAL",
                subject=domain,
                summary=f"DomScan security score for {domain} is {score:.1f}",
                details={"domain": domain, "security_score": score},
                client_id=client_id,
                site_id=site_id,
            )
        )
    elif score < policy["domscan_warn_score"]:
        findings.append(
            _finding(
                code="DOMSCAN_SCORE_LOW",
                severity="WARN",
                subject=domain,
                summary=f"DomScan security score for {domain} is {score:.1f}",
                details={"domain": domain, "security_score": score},
                client_id=client_id,
                site_id=site_id,
            )
        )
    previous = export.get("previous_security_score")
    if previous is not None:
        drop = float(previous) - score
        if drop >= policy["domscan_critical_drop"]:
            severity = "CRITICAL"
        elif drop >= policy["domscan_warn_drop"]:
            severity = "WARN"
        else:
            severity = ""
        if severity:
            findings.append(
                _finding(
                    code="DOMSCAN_SCORE_DROP",
                    severity=severity,
                    subject=domain,
                    summary=(
                        f"DomScan security score for {domain} dropped from "
                        f"{float(previous):.1f} to {score:.1f}"
                    ),
                    details={
                        "domain": domain,
                        "security_score": score,
                        "previous_security_score": float(previous),
                        "drop": drop,
                    },
                    client_id=client_id,
                    site_id=site_id,
                )
            )
    return findings


def evaluate_zerorank(snapshot: dict[str, Any], policy: dict[str, Any]) -> list[dict[str, Any]]:
    export = snapshot.get("zerorank")
    if not export:
        return []
    findings: list[dict[str, Any]] = []
    domain = export["domain"]
    client_id = snapshot["client_id"]
    site_id = snapshot["site_id"]
    top_n = int(policy["zerorank_top_n"])
    for row in export["keywords"]:
        if not row.get("top_keyword", True):
            continue
        keyword = row["keyword"]
        rank = row.get("rank")
        previous = row.get("previous_rank")
        subject = f"{domain}:{keyword}"
        if previous is None:
            continue
        if rank is None:
            findings.append(
                _finding(
                    code="ZERORANK_DROPPED_OUT",
                    severity="CRITICAL",
                    subject=subject,
                    summary=f"Keyword '{keyword}' dropped out of tracked ZeroRank results",
                    details={
                        "domain": domain,
                        "keyword": keyword,
                        "previous_rank": previous,
                        "rank": None,
                    },
                    client_id=client_id,
                    site_id=site_id,
                )
            )
            continue
        drop = rank - previous
        if drop <= 0:
            continue
        if previous <= top_n and rank > top_n:
            severity = "CRITICAL"
            code = "ZERORANK_DROPPED_OUT"
            summary = (
                f"Keyword '{keyword}' fell out of the top {top_n} "
                f"(rank {previous} -> {rank})"
            )
        elif drop >= policy["zerorank_critical_drop"]:
            severity = "CRITICAL"
            code = "ZERORANK_RANK_DROP"
            summary = f"Keyword '{keyword}' rank dropped from {previous} to {rank}"
        elif drop >= policy["zerorank_warn_drop"]:
            severity = "WARN"
            code = "ZERORANK_RANK_DROP"
            summary = f"Keyword '{keyword}' rank dropped from {previous} to {rank}"
        else:
            continue
        findings.append(
            _finding(
                code=code,
                severity=severity,
                subject=subject,
                summary=summary,
                details={
                    "domain": domain,
                    "keyword": keyword,
                    "previous_rank": previous,
                    "rank": rank,
                    "drop": drop,
                },
                client_id=client_id,
                site_id=site_id,
            )
        )
    return findings


def evaluate_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    policy = merge_policy(snapshot.get("policy") if isinstance(snapshot.get("policy"), dict) else {})
    findings = (
        evaluate_http(snapshot, policy)
        + evaluate_tls(snapshot, policy)
        + evaluate_dns(snapshot, policy)
        + evaluate_domscan(snapshot, policy)
        + evaluate_zerorank(snapshot, policy)
    )
    findings.sort(key=lambda item: (item["code"], item["subject"], item["severity"]))
    previous_keys = set(snapshot.get("previous_alert_keys") or [])
    alerts: list[dict[str, Any]] = []
    for finding in findings:
        if finding["severity"] == "OK":
            continue
        duplicate = finding["dedupe_key"] in previous_keys
        alerts.append(
            {
                "dedupe_key": finding["dedupe_key"],
                "code": finding["code"],
                "severity": finding["severity"],
                "subject": finding["subject"],
                "summary": finding["summary"],
                "duplicate": duplicate,
                "emit": not duplicate,
            }
        )
    alerts.sort(key=lambda item: (item["code"], item["subject"], item["dedupe_key"]))
    overall = max_severity([finding["severity"] for finding in findings] or ["OK"])
    return {
        "policy": policy,
        "findings": findings,
        "alerts": alerts,
        "overall_severity": overall,
        "new_alert_count": sum(1 for alert in alerts if alert["emit"]),
        "suppressed_alert_count": sum(1 for alert in alerts if alert["duplicate"]),
    }
