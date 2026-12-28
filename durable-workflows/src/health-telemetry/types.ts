export const SSL_WARNING_DAYS = 14;
export const SSL_CRITICAL_DAYS = 7;
export const WQT_DROP_ALERT_POINTS = 10;
export const UPTIME_WARNING_PCT = 99.5;
export const UPTIME_CRITICAL_PCT = 98;

export const HEALTH_SEVERITIES = ["ok", "warning", "critical"] as const;
export type HealthSeverity = (typeof HEALTH_SEVERITIES)[number];

export const SSL_SEVERITIES = ["ok", "warning", "critical", "unknown"] as const;
export type SslSeverity = (typeof SSL_SEVERITIES)[number];

export const HEALTH_ALERT_CODES = [
  "https_downtime",
  "uptime_degraded",
  "ssl_expiry_warning",
  "ssl_expiry_critical",
  "wqt_score_drop",
  "rating_drop",
] as const;
export type HealthAlertCode = (typeof HEALTH_ALERT_CODES)[number];

export interface ClientSiteTarget {
  operation_ref: string;
  client_name: string;
  domain: string;
  https_url: string;
}

export interface WqtSnapshot {
  score: number;
  previous_score: number | null;
  delta: number;
  top_issues: string[];
  source: "wqt_artifact";
}

export interface HttpsProbeResult {
  url: string;
  ok: boolean;
  status_code: number | null;
  latency_ms: number;
  error: string | null;
  probed_at: string;
}

export interface SslCertResult {
  domain: string;
  valid: boolean;
  expires_at: string | null;
  days_remaining: number | null;
  severity: SslSeverity;
  issuer: string | null;
  error: string | null;
}

export interface ReputationSnapshot {
  review_count: number;
  average_rating: number;
  captured_at: string;
}

export interface ReputationDelta {
  previous: ReputationSnapshot | null;
  current: ReputationSnapshot;
  review_count_delta: number;
  rating_delta: number;
}

export interface HealthAlert {
  code: HealthAlertCode;
  severity: Exclude<HealthSeverity, "ok">;
  message: string;
}

export interface ClientHealthEvaluation {
  target: ClientSiteTarget;
  https: HttpsProbeResult;
  ssl: SslCertResult;
  wqt: WqtSnapshot | null;
  reputation: ReputationDelta | null;
  uptime_pct: number;
  alerts: HealthAlert[];
  overall: HealthSeverity;
}

export interface CompletedCareTaskLog {
  completed_care_tasks: string[];
  next_month_priorities: string[];
}

export type FetchLike = (
  input: string,
  init?: { method?: string; redirect?: "follow" | "manual" | "error"; signal?: AbortSignal },
) => Promise<{ status: number }>;

export interface TlsCertificateInfo {
  expires_at: string;
  issuer: string | null;
}

export type TlsProbe = (domain: string) => Promise<TlsCertificateInfo>;

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; reasons: string[] };
