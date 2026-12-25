import {
  UPTIME_CRITICAL_PCT,
  UPTIME_WARNING_PCT,
  WQT_DROP_ALERT_POINTS,
  type ClientHealthEvaluation,
  type ClientSiteTarget,
  type HealthAlert,
  type HealthSeverity,
  type HttpsProbeResult,
  type ReputationDelta,
  type SslCertResult,
  type WqtSnapshot,
} from "./types.js";
import { uptimePctFromSamples } from "./collectors.js";

export function evaluateHealthThresholds(input: {
  https: HttpsProbeResult;
  ssl: SslCertResult;
  wqt: WqtSnapshot | null;
  reputation: ReputationDelta | null;
  uptime_pct: number;
}): HealthAlert[] {
  const alerts: HealthAlert[] = [];

  if (!input.https.ok) {
    alerts.push({
      code: "https_downtime",
      severity: "critical",
      message: `HTTPS downtime detected for ${input.https.url} (${input.https.error ?? `status ${input.https.status_code ?? "n/a"}`}).`,
    });
  } else if (input.uptime_pct < UPTIME_CRITICAL_PCT) {
    alerts.push({
      code: "uptime_degraded",
      severity: "critical",
      message: `Uptime ${input.uptime_pct.toFixed(2)}% is below ${UPTIME_CRITICAL_PCT}%.`,
    });
  } else if (input.uptime_pct < UPTIME_WARNING_PCT) {
    alerts.push({
      code: "uptime_degraded",
      severity: "warning",
      message: `Uptime ${input.uptime_pct.toFixed(2)}% is below ${UPTIME_WARNING_PCT}%.`,
    });
  }

  switch (input.ssl.severity) {
    case "critical":
      alerts.push({
        code: "ssl_expiry_critical",
        severity: "critical",
        message:
          input.ssl.days_remaining !== null && input.ssl.days_remaining < 0
            ? `TLS certificate for ${input.ssl.domain} has expired.`
            : `TLS certificate for ${input.ssl.domain} expires in ${input.ssl.days_remaining ?? "unknown"} days.`,
      });
      break;
    case "warning":
      alerts.push({
        code: "ssl_expiry_warning",
        severity: "warning",
        message: `TLS certificate for ${input.ssl.domain} expires in ${input.ssl.days_remaining ?? "unknown"} days.`,
      });
      break;
    case "ok":
    case "unknown":
      break;
    default: {
      const exhaustive: never = input.ssl.severity;
      throw new Error(`unsupported_ssl_severity:${exhaustive}`);
    }
  }

  if (input.wqt !== null && input.wqt.delta <= -WQT_DROP_ALERT_POINTS) {
    alerts.push({
      code: "wqt_score_drop",
      severity: input.wqt.delta <= -20 ? "critical" : "warning",
      message: `WQT quality score dropped ${Math.abs(input.wqt.delta)} points to ${input.wqt.score}.`,
    });
  }

  if (input.reputation !== null && input.reputation.rating_delta < 0) {
    alerts.push({
      code: "rating_drop",
      severity: input.reputation.rating_delta <= -0.3 ? "critical" : "warning",
      message: `Average rating dropped by ${Math.abs(input.reputation.rating_delta).toFixed(2)} to ${input.reputation.current.average_rating.toFixed(2)}.`,
    });
  }

  return alerts;
}

export function overallSeverity(alerts: readonly HealthAlert[]): HealthSeverity {
  if (alerts.some((alert) => alert.severity === "critical")) {
    return "critical";
  }
  if (alerts.some((alert) => alert.severity === "warning")) {
    return "warning";
  }
  return "ok";
}

export function buildHealthEvaluation(input: {
  target: ClientSiteTarget;
  https: HttpsProbeResult;
  ssl: SslCertResult;
  wqt: WqtSnapshot | null;
  reputation: ReputationDelta | null;
  https_samples: readonly boolean[] | null;
}): ClientHealthEvaluation {
  const uptime_pct = uptimePctFromSamples(input.https_samples, input.https);
  const alerts = evaluateHealthThresholds({
    https: input.https,
    ssl: input.ssl,
    wqt: input.wqt,
    reputation: input.reputation,
    uptime_pct,
  });
  return {
    target: input.target,
    https: input.https,
    ssl: input.ssl,
    wqt: input.wqt,
    reputation: input.reputation,
    uptime_pct,
    alerts,
    overall: overallSeverity(alerts),
  };
}
