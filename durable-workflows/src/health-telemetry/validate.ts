import {
  BILLING_PERIOD_PATTERN,
  MAX_OPERATION_REF_LENGTH,
  MAX_SHORT_TEXT_LENGTH,
  MAX_TEXT_LENGTH,
  OPERATION_REF_PATTERN,
  isBillingPeriod,
  normalizeDomain,
} from "../client-ops/validate.js";
import { sanitizePlainText } from "../client-ops/escape.js";
import type {
  ClientSiteTarget,
  CompletedCareTaskLog,
  ReputationSnapshot,
  ValidationResult,
} from "./types.js";

export interface CollectHealthInput {
  target: ClientSiteTarget;
  billing_period: string;
  wqt_artifact: unknown;
  reputation_previous: ReputationSnapshot | null;
  reputation_current: ReputationSnapshot | null;
  https_samples: boolean[] | null;
  https_fixture: HttpsFixture | null;
  ssl_fixture: SslFixture | null;
  now: string | null;
  care: CompletedCareTaskLog;
}

export interface HttpsFixture {
  status_code: number | null;
  latency_ms: number;
  error: string | null;
}

export interface SslFixture {
  expires_at: string;
  issuer: string | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readString(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function readNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function requireText(
  reasons: string[],
  field: string,
  value: unknown,
  maxLength: number,
): string | null {
  const raw = readString(value);
  if (raw === null) {
    reasons.push(`missing_${field}`);
    return null;
  }
  const sanitized = sanitizePlainText(raw);
  if (sanitized.length < 1) {
    reasons.push(`missing_${field}`);
    return null;
  }
  if (sanitized.length > maxLength) {
    reasons.push(`invalid_${field}`);
    return null;
  }
  return sanitized;
}

function readStringList(
  reasons: string[],
  field: string,
  value: unknown,
  required: boolean,
): string[] | null {
  if (value === undefined || value === null) {
    if (required) {
      reasons.push(`missing_${field}`);
      return null;
    }
    return [];
  }
  if (!Array.isArray(value)) {
    reasons.push(`invalid_${field}`);
    return null;
  }
  const items: string[] = [];
  for (const entry of value) {
    if (typeof entry !== "string") {
      reasons.push(`invalid_${field}`);
      return null;
    }
    const sanitized = sanitizePlainText(entry);
    if (sanitized.length < 1 || sanitized.length > MAX_TEXT_LENGTH) {
      reasons.push(`invalid_${field}`);
      return null;
    }
    items.push(sanitized);
  }
  return items;
}

function parseReputationSnapshot(
  reasons: string[],
  field: string,
  value: unknown,
): ReputationSnapshot | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (!isRecord(value)) {
    reasons.push(`invalid_${field}`);
    return null;
  }
  const reviewCount = readNumber(value.review_count);
  const averageRating = readNumber(value.average_rating);
  const capturedAt = requireText(reasons, `${field}_captured_at`, value.captured_at, 40);
  if (
    reviewCount === null ||
    !Number.isInteger(reviewCount) ||
    reviewCount < 0
  ) {
    reasons.push(`invalid_${field}_review_count`);
  }
  if (averageRating === null || averageRating < 0 || averageRating > 5) {
    reasons.push(`invalid_${field}_average_rating`);
  }
  if (
    reviewCount === null ||
    averageRating === null ||
    capturedAt === null ||
    reasons.some((reason) => reason.startsWith(`invalid_${field}`))
  ) {
    return null;
  }
  return {
    review_count: reviewCount,
    average_rating: averageRating,
    captured_at: capturedAt,
  };
}

function parseHttpsFixture(
  reasons: string[],
  value: unknown,
): HttpsFixture | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (!isRecord(value)) {
    reasons.push("invalid_https_fixture");
    return null;
  }
  const latency = readNumber(value.latency_ms);
  if (latency === null || latency < 0) {
    reasons.push("invalid_https_fixture_latency_ms");
    return null;
  }
  let statusCode: number | null = null;
  if (value.status_code !== undefined && value.status_code !== null) {
    const status = readNumber(value.status_code);
    if (status === null || !Number.isInteger(status) || status < 0) {
      reasons.push("invalid_https_fixture_status_code");
      return null;
    }
    statusCode = status;
  }
  let error: string | null = null;
  if (value.error !== undefined && value.error !== null) {
    const raw = readString(value.error);
    if (raw === null) {
      reasons.push("invalid_https_fixture_error");
      return null;
    }
    error = sanitizePlainText(raw) || null;
  }
  return { status_code: statusCode, latency_ms: latency, error };
}

function parseSslFixture(reasons: string[], value: unknown): SslFixture | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (!isRecord(value)) {
    reasons.push("invalid_ssl_fixture");
    return null;
  }
  const expiresAt = requireText(reasons, "ssl_fixture_expires_at", value.expires_at, 40);
  if (expiresAt === null) {
    return null;
  }
  if (Number.isNaN(Date.parse(expiresAt))) {
    reasons.push("invalid_ssl_fixture_expires_at");
    return null;
  }
  let issuer: string | null = null;
  if (value.issuer !== undefined && value.issuer !== null) {
    const raw = readString(value.issuer);
    if (raw === null) {
      reasons.push("invalid_ssl_fixture_issuer");
      return null;
    }
    issuer = sanitizePlainText(raw) || null;
  }
  return { expires_at: expiresAt, issuer };
}

function parseHttpsSamples(reasons: string[], value: unknown): boolean[] | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (!Array.isArray(value) || value.length === 0) {
    reasons.push("invalid_https_samples");
    return null;
  }
  const samples: boolean[] = [];
  for (const entry of value) {
    if (typeof entry !== "boolean") {
      reasons.push("invalid_https_samples");
      return null;
    }
    samples.push(entry);
  }
  return samples;
}

export function httpsUrlForDomain(domain: string, rawUrl: unknown): string | null {
  if (rawUrl === undefined || rawUrl === null || rawUrl === "") {
    return `https://${domain}/`;
  }
  const text = readString(rawUrl);
  if (text === null) {
    return null;
  }
  try {
    const parsed = new URL(sanitizePlainText(text));
    if (parsed.protocol !== "https:") {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

export function validateCollectHealthInput(
  raw: unknown,
): ValidationResult<CollectHealthInput> {
  const reasons: string[] = [];
  if (!isRecord(raw)) {
    return { ok: false, reasons: ["invalid_payload"] };
  }

  const operationRef = requireText(
    reasons,
    "operation_ref",
    raw.operation_ref,
    MAX_OPERATION_REF_LENGTH,
  );
  if (operationRef !== null && !OPERATION_REF_PATTERN.test(operationRef)) {
    reasons.push("invalid_operation_ref");
  }

  const clientName = requireText(
    reasons,
    "client_name",
    raw.client_name,
    MAX_SHORT_TEXT_LENGTH,
  );

  const domainRaw = requireText(reasons, "domain", raw.domain, MAX_SHORT_TEXT_LENGTH);
  const domain = domainRaw === null ? null : normalizeDomain(domainRaw);
  if (domainRaw !== null && domain === null) {
    reasons.push("invalid_domain");
  }

  const billingPeriod = requireText(
    reasons,
    "billing_period",
    raw.billing_period,
    7,
  );
  if (billingPeriod !== null && !isBillingPeriod(billingPeriod)) {
    reasons.push("invalid_billing_period");
  }
  if (billingPeriod !== null && !BILLING_PERIOD_PATTERN.test(billingPeriod)) {
    reasons.push("invalid_billing_period");
  }

  const httpsUrl =
    domain === null ? null : httpsUrlForDomain(domain, raw.https_url);
  if (domain !== null && httpsUrl === null) {
    reasons.push("invalid_https_url");
  }

  if (raw.wqt_artifact === undefined || raw.wqt_artifact === null) {
    reasons.push("missing_wqt_artifact");
  }

  const reputationPrevious = parseReputationSnapshot(
    reasons,
    "reputation_previous",
    raw.reputation_previous,
  );
  const reputationCurrent = parseReputationSnapshot(
    reasons,
    "reputation_current",
    raw.reputation_current,
  );
  if (raw.reputation_current === undefined || raw.reputation_current === null) {
    reasons.push("missing_reputation_current");
  }

  const httpsSamples = parseHttpsSamples(reasons, raw.https_samples);
  const httpsFixture = parseHttpsFixture(reasons, raw.https_fixture);
  const sslFixture = parseSslFixture(reasons, raw.ssl_fixture);

  let now: string | null = null;
  if (raw.now !== undefined && raw.now !== null) {
    const nowRaw = requireText(reasons, "now", raw.now, 40);
    if (nowRaw !== null && Number.isNaN(Date.parse(nowRaw))) {
      reasons.push("invalid_now");
    } else {
      now = nowRaw;
    }
  }

  const completed = readStringList(
    reasons,
    "completed_care_tasks",
    raw.completed_care_tasks,
    false,
  );
  const priorities = readStringList(
    reasons,
    "next_month_priorities",
    raw.next_month_priorities,
    false,
  );

  if (reasons.length > 0) {
    return { ok: false, reasons: uniqueReasons(reasons) };
  }

  return {
    ok: true,
    value: {
      target: {
        operation_ref: operationRef!,
        client_name: clientName!,
        domain: domain!,
        https_url: httpsUrl!,
      },
      billing_period: billingPeriod!,
      wqt_artifact: raw.wqt_artifact,
      reputation_previous: reputationPrevious,
      reputation_current: reputationCurrent,
      https_samples: httpsSamples,
      https_fixture: httpsFixture,
      ssl_fixture: sslFixture,
      now,
      care: {
        completed_care_tasks: completed ?? [],
        next_month_priorities: priorities ?? [],
      },
    },
  };
}

function uniqueReasons(reasons: string[]): string[] {
  return [...new Set(reasons)];
}
