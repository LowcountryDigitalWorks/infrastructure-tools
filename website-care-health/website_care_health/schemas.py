"""Normalized snapshot and probe schemas for Website Care health monitoring."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from .strict_json import StrictJsonError, loads_strict

INPUT_SCHEMA = "ldw.website-care-health.input.v1"
DNS_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "SPF", "DMARC")
PERIODS = ("weekly", "monthly")
ISO_UTC = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)


class SchemaError(ValueError):
    """Raised when a snapshot fails schema validation."""


def parse_utc(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not ISO_UTC.match(value):
        raise SchemaError(f"INVALID_TIMESTAMP:{field}")
    normalized = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise SchemaError(f"INVALID_TIMESTAMP:{field}") from exc
    if parsed.tzinfo is None:
        raise SchemaError(f"NAIVE_TIMESTAMP:{field}")
    return parsed.astimezone(timezone.utc)


def format_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def _require_dict(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise SchemaError(f"OBJECT_REQUIRED:{field}")
    return value


def _require_list(value: Any, field: str) -> list[Any]:
    if not isinstance(value, list):
        raise SchemaError(f"ARRAY_REQUIRED:{field}")
    return value


def _require_str(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SchemaError(f"STRING_REQUIRED:{field}")
    return value.strip()


def _optional_str(value: Any, field: str) -> str | None:
    if value is None:
        return None
    return _require_str(value, field)


def _require_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SchemaError(f"INT_REQUIRED:{field}")
    return value


def _require_number(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SchemaError(f"NUMBER_REQUIRED:{field}")
    number = float(value)
    if number != number or number in (float("inf"), float("-inf")):
        raise SchemaError(f"FINITE_NUMBER_REQUIRED:{field}")
    return number


def _sorted_unique_strings(values: Any, field: str) -> list[str]:
    items = _require_list(values, field)
    out: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(items):
        text = _require_str(item, f"{field}[{index}]")
        key = text.lower()
        if key not in seen:
            seen.add(key)
            out.append(text)
    return sorted(out, key=lambda item: item.lower())


def _extract_spf(txt_records: list[str], explicit: str | None) -> str | None:
    if explicit:
        return explicit.strip()
    matches = [record for record in txt_records if record.lower().startswith("v=spf1")]
    if not matches:
        return None
    return sorted(matches, key=str.lower)[0]


def _extract_dmarc(txt_records: list[str], explicit: str | None) -> str | None:
    if explicit:
        return explicit.strip()
    matches = [record for record in txt_records if record.lower().startswith("v=dmarc1")]
    if not matches:
        return None
    return sorted(matches, key=str.lower)[0]


def normalize_http_probe(raw: Any, index: int) -> dict[str, Any]:
    probe = _require_dict(raw, f"http_probes[{index}]")
    status = probe.get("status_code")
    if status is None:
        status_code = 0
    else:
        status_code = _require_int(status, f"http_probes[{index}].status_code")
        if status_code < 0 or status_code > 599:
            raise SchemaError(f"HTTP_STATUS_RANGE:http_probes[{index}].status_code")
    latency = probe.get("latency_ms")
    latency_ms = None if latency is None else _require_number(
        latency, f"http_probes[{index}].latency_ms"
    )
    if latency_ms is not None and latency_ms < 0:
        raise SchemaError(f"LATENCY_NEGATIVE:http_probes[{index}].latency_ms")
    baseline = probe.get("baseline_latency_ms")
    baseline_latency_ms = None if baseline is None else _require_number(
        baseline, f"http_probes[{index}].baseline_latency_ms"
    )
    return {
        "url": _require_str(probe.get("url"), f"http_probes[{index}].url"),
        "status_code": status_code,
        "latency_ms": latency_ms,
        "baseline_latency_ms": baseline_latency_ms,
        "error": _optional_str(probe.get("error"), f"http_probes[{index}].error"),
    }


def normalize_tls_check(raw: Any, index: int, observed_at: datetime) -> dict[str, Any]:
    check = _require_dict(raw, f"tls_checks[{index}]")
    expires_at = parse_utc(check.get("expires_at"), f"tls_checks[{index}].expires_at")
    remaining = check.get("days_remaining")
    if remaining is None:
        delta = expires_at - observed_at
        days_remaining = int(delta.total_seconds() // 86400)
    else:
        days_remaining = _require_int(remaining, f"tls_checks[{index}].days_remaining")
    return {
        "host": _require_str(check.get("host"), f"tls_checks[{index}].host").lower(),
        "expires_at": format_utc(expires_at),
        "days_remaining": days_remaining,
        "issuer": _optional_str(check.get("issuer"), f"tls_checks[{index}].issuer"),
    }


def normalize_dns_records(raw: Any, field: str) -> dict[str, Any]:
    records = _require_dict(raw, field)
    txt = _sorted_unique_strings(records.get("TXT", []), f"{field}.TXT")
    spf = _extract_spf(txt, _optional_str(records.get("SPF"), f"{field}.SPF"))
    dmarc_source = records.get("DMARC")
    dmarc_txt = txt
    if isinstance(records.get("DMARC_TXT"), list):
        dmarc_txt = _sorted_unique_strings(records.get("DMARC_TXT"), f"{field}.DMARC_TXT")
    dmarc = _extract_dmarc(
        dmarc_txt,
        _optional_str(dmarc_source, f"{field}.DMARC") if dmarc_source is not None else None,
    )
    return {
        "A": _sorted_unique_strings(records.get("A", []), f"{field}.A"),
        "AAAA": _sorted_unique_strings(records.get("AAAA", []), f"{field}.AAAA"),
        "CNAME": _sorted_unique_strings(records.get("CNAME", []), f"{field}.CNAME"),
        "MX": _sorted_unique_strings(records.get("MX", []), f"{field}.MX"),
        "TXT": txt,
        "SPF": spf,
        "DMARC": dmarc,
    }


def normalize_dns_snapshot(raw: Any, index: int) -> dict[str, Any]:
    snapshot = _require_dict(raw, f"dns_snapshots[{index}]")
    previous = snapshot.get("previous")
    return {
        "domain": _require_str(snapshot.get("domain"), f"dns_snapshots[{index}].domain").lower(),
        "current": normalize_dns_records(
            snapshot.get("current", snapshot.get("records", {})),
            f"dns_snapshots[{index}].current",
        ),
        "previous": None
        if previous is None
        else normalize_dns_records(previous, f"dns_snapshots[{index}].previous"),
    }


def _normalize_finding(raw: Any, field: str) -> dict[str, Any]:
    finding = _require_dict(raw, field)
    severity = _optional_str(finding.get("severity"), f"{field}.severity")
    return {
        "id": _require_str(finding.get("id") or finding.get("code") or finding.get("title"), f"{field}.id"),
        "title": _require_str(finding.get("title") or finding.get("id") or "finding", f"{field}.title"),
        "severity": None if severity is None else severity.upper(),
    }


def normalize_domscan(raw: Any) -> dict[str, Any]:
    export = _require_dict(raw, "domscan")
    score_value = export.get("security_score", export.get("score", export.get("domain_score")))
    if score_value is None:
        raise SchemaError("NUMBER_REQUIRED:domscan.security_score")
    score = _require_number(score_value, "domscan.security_score")
    if score < 0 or score > 100:
        raise SchemaError("DOMSCAN_SCORE_RANGE")
    previous = export.get("previous_security_score", export.get("previous_score"))
    previous_score = None if previous is None else _require_number(
        previous, "domscan.previous_security_score"
    )
    findings_raw = export.get("findings", export.get("issues", []))
    findings = [
        _normalize_finding(item, f"domscan.findings[{index}]")
        for index, item in enumerate(_require_list(findings_raw, "domscan.findings"))
    ]
    findings.sort(key=lambda item: (item["id"], item["title"]))
    return {
        "domain": _require_str(export.get("domain"), "domscan.domain").lower(),
        "security_score": score,
        "previous_security_score": previous_score,
        "grade": _optional_str(export.get("grade"), "domscan.grade"),
        "findings": findings,
    }


def normalize_zerorank(raw: Any) -> dict[str, Any]:
    export = _require_dict(raw, "zerorank")
    keywords_raw = export.get("keywords", export.get("ranks", []))
    keywords: list[dict[str, Any]] = []
    for index, item in enumerate(_require_list(keywords_raw, "zerorank.keywords")):
        row = _require_dict(item, f"zerorank.keywords[{index}]")
        rank_value = row.get("rank", row.get("position"))
        previous_value = row.get("previous_rank", row.get("previous_position"))
        rank = None if rank_value is None else _require_int(
            rank_value, f"zerorank.keywords[{index}].rank"
        )
        previous_rank = None if previous_value is None else _require_int(
            previous_value, f"zerorank.keywords[{index}].previous_rank"
        )
        if rank is not None and rank < 1:
            raise SchemaError(f"RANK_RANGE:zerorank.keywords[{index}].rank")
        keywords.append(
            {
                "keyword": _require_str(
                    row.get("keyword") or row.get("query"),
                    f"zerorank.keywords[{index}].keyword",
                ),
                "rank": rank,
                "previous_rank": previous_rank,
                "top_keyword": bool(row.get("top_keyword", row.get("tracked", True))),
            }
        )
    keywords.sort(key=lambda item: item["keyword"].lower())
    return {
        "domain": _require_str(export.get("domain"), "zerorank.domain").lower(),
        "keywords": keywords,
    }


def normalize_input(raw: Any) -> dict[str, Any]:
    payload = _require_dict(raw, "input")
    schema = payload.get("schema", INPUT_SCHEMA)
    if schema != INPUT_SCHEMA:
        raise SchemaError(f"UNSUPPORTED_SCHEMA:{schema}")
    observed_at = parse_utc(payload.get("observed_at"), "observed_at")
    period = payload.get("period", "weekly")
    if period not in PERIODS:
        raise SchemaError(f"INVALID_PERIOD:{period}")
    previous_alert_keys = payload.get("previous_alert_keys", [])
    keys = [
        _require_str(item, f"previous_alert_keys[{index}]").lower()
        for index, item in enumerate(_require_list(previous_alert_keys, "previous_alert_keys"))
    ]
    http_probes = [
        normalize_http_probe(item, index)
        for index, item in enumerate(_require_list(payload.get("http_probes", []), "http_probes"))
    ]
    tls_checks = [
        normalize_tls_check(item, index, observed_at)
        for index, item in enumerate(_require_list(payload.get("tls_checks", []), "tls_checks"))
    ]
    dns_snapshots = [
        normalize_dns_snapshot(item, index)
        for index, item in enumerate(
            _require_list(payload.get("dns_snapshots", []), "dns_snapshots")
        )
    ]
    http_probes.sort(key=lambda item: item["url"])
    tls_checks.sort(key=lambda item: item["host"])
    dns_snapshots.sort(key=lambda item: item["domain"])
    return {
        "schema": INPUT_SCHEMA,
        "client_id": _require_str(payload.get("client_id"), "client_id"),
        "client_name": _optional_str(payload.get("client_name"), "client_name")
        or _require_str(payload.get("client_id"), "client_id"),
        "site_id": _require_str(payload.get("site_id"), "site_id").lower(),
        "site_url": _optional_str(payload.get("site_url"), "site_url"),
        "observed_at": format_utc(observed_at),
        "period": period,
        "http_probes": http_probes,
        "tls_checks": tls_checks,
        "dns_snapshots": dns_snapshots,
        "domscan": None if payload.get("domscan") is None else normalize_domscan(payload.get("domscan")),
        "zerorank": None
        if payload.get("zerorank") is None
        else normalize_zerorank(payload.get("zerorank")),
        "previous_alert_keys": sorted(set(keys)),
        "policy": payload.get("policy") if isinstance(payload.get("policy"), dict) else {},
        "source": _optional_str(payload.get("source"), "source") or "cli",
    }


def normalize_input_text(text: str) -> dict[str, Any]:
    try:
        raw = loads_strict(text)
    except StrictJsonError as exc:
        raise SchemaError(str(exc)) from exc
    return normalize_input(raw)
