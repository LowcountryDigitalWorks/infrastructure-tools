import {
  generateProofOfValueReport,
  type MonthlyProofOfValueInput,
  type ProofOfValueReportResult,
} from "../client-ops/proofOfValueReportGenerator.js";
import type { ValidationResult } from "../client-ops/validate.js";
import type {
  ClientHealthEvaluation,
  CompletedCareTaskLog,
} from "./types.js";

export function sslSecuritySummary(evaluation: ClientHealthEvaluation): string {
  const { ssl, https } = evaluation;
  const httpsPart = https.ok
    ? `HTTPS available (${https.status_code ?? "n/a"}, ${https.latency_ms} ms)`
    : `HTTPS unavailable (${https.error ?? `status ${https.status_code ?? "n/a"}`})`;

  if (ssl.severity === "unknown" || ssl.days_remaining === null || ssl.expires_at === null) {
    return `${httpsPart}. TLS certificate status unknown${ssl.error ? `: ${ssl.error}` : ""}.`;
  }

  const issuer = ssl.issuer ? ` Issuer: ${ssl.issuer}.` : "";
  switch (ssl.severity) {
    case "ok":
      return `${httpsPart}. TLS certificate valid; ${ssl.days_remaining} days remaining (expires ${ssl.expires_at}).${issuer}`;
    case "warning":
      return `${httpsPart}. TLS certificate expires in ${ssl.days_remaining} days (${ssl.expires_at}); renew within 14 days.${issuer}`;
    case "critical":
      return `${httpsPart}. TLS certificate ${ssl.days_remaining < 0 ? "expired" : `expires in ${ssl.days_remaining} days`} (${ssl.expires_at}).${issuer}`;
    default: {
      const exhaustive: never = ssl.severity;
      return exhaustive;
    }
  }
}

export function telemetryToProofOfValueInput(
  evaluation: ClientHealthEvaluation,
  billingPeriod: string,
  care: CompletedCareTaskLog,
): ValidationResult<MonthlyProofOfValueInput> {
  if (evaluation.wqt === null) {
    return { ok: false, reasons: ["missing_wqt_snapshot"] };
  }
  if (evaluation.reputation === null) {
    return { ok: false, reasons: ["missing_reputation_snapshot"] };
  }

  const priorities =
    care.next_month_priorities.length > 0
      ? care.next_month_priorities
      : defaultPriorities(evaluation);

  return {
    ok: true,
    value: {
      operation_ref: evaluation.target.operation_ref,
      client_name: evaluation.target.client_name,
      domain: evaluation.target.domain,
      billing_period: billingPeriod,
      uptime_pct: evaluation.uptime_pct,
      wqt_quality_score: evaluation.wqt.score,
      wqt_quality_delta: evaluation.wqt.delta,
      ssl_security_summary: sslSecuritySummary(evaluation),
      review_count: evaluation.reputation.current.review_count,
      rating_delta: evaluation.reputation.rating_delta,
      completed_care_tasks: care.completed_care_tasks,
      next_month_priorities: priorities,
    },
  };
}

function defaultPriorities(evaluation: ClientHealthEvaluation): string[] {
  const items: string[] = [];
  for (const alert of evaluation.alerts) {
    items.push(alert.message);
  }
  if (evaluation.wqt) {
    for (const issue of evaluation.wqt.top_issues.slice(0, 3)) {
      items.push(`WQT: ${issue}`);
    }
  }
  if (items.length === 0) {
    items.push("Priorities will be confirmed with Eddie.");
  }
  return items;
}

export function buildPovFromTelemetry(
  evaluation: ClientHealthEvaluation,
  billingPeriod: string,
  care: CompletedCareTaskLog,
): ValidationResult<ProofOfValueReportResult> {
  const input = telemetryToProofOfValueInput(evaluation, billingPeriod, care);
  if (!input.ok) {
    return input;
  }
  return generateProofOfValueReport(input.value);
}
