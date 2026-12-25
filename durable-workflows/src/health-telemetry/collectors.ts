import tls from "node:tls";
import { sanitizePlainText } from "../client-ops/escape.js";
import {
  SSL_CRITICAL_DAYS,
  SSL_WARNING_DAYS,
  type FetchLike,
  type HttpsProbeResult,
  type ReputationDelta,
  type ReputationSnapshot,
  type SslCertResult,
  type SslSeverity,
  type TlsProbe,
  type ValidationResult,
  type WqtSnapshot,
} from "./types.js";

const MAX_TOP_ISSUES = 10;
const DEFAULT_HTTPS_TIMEOUT_MS = 8000;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function parseJsonIfString(raw: unknown): unknown {
  if (typeof raw !== "string") {
    return raw;
  }
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return raw;
  }
}

function readScore(record: Record<string, unknown>): number | null {
  const direct =
    readNumber(record.score) ??
    readNumber(record.quality_score) ??
    readNumber(record.wqt_quality_score) ??
    readNumber(record.overall_score);
  if (direct !== null) {
    return direct;
  }
  if (isRecord(record.quality)) {
    return (
      readNumber(record.quality.score) ??
      readNumber(record.quality.quality_score)
    );
  }
  if (isRecord(record.summary)) {
    return readNumber(record.summary.score) ?? readNumber(record.summary.quality_score);
  }
  return null;
}

function readPreviousScore(record: Record<string, unknown>): number | null {
  const direct =
    readNumber(record.previous_score) ??
    readNumber(record.previousScore) ??
    readNumber(record.previous_quality_score) ??
    readNumber(record.wqt_previous_score);
  if (direct !== null) {
    return direct;
  }
  if (isRecord(record.quality)) {
    return (
      readNumber(record.quality.previous_score) ??
      readNumber(record.quality.previousScore)
    );
  }
  return null;
}

function readDelta(record: Record<string, unknown>): number | null {
  return (
    readNumber(record.delta) ??
    readNumber(record.quality_delta) ??
    readNumber(record.wqt_quality_delta) ??
    (isRecord(record.quality)
      ? (readNumber(record.quality.delta) ?? readNumber(record.quality.quality_delta))
      : null)
  );
}

function issueLabel(entry: unknown): string | null {
  if (typeof entry === "string") {
    const sanitized = sanitizePlainText(entry);
    return sanitized.length > 0 ? sanitized : null;
  }
  if (!isRecord(entry)) {
    return null;
  }
  const raw =
    (typeof entry.title === "string" && entry.title) ||
    (typeof entry.message === "string" && entry.message) ||
    (typeof entry.issue === "string" && entry.issue) ||
    (typeof entry.name === "string" && entry.name) ||
    null;
  if (raw === null) {
    return null;
  }
  const sanitized = sanitizePlainText(raw);
  return sanitized.length > 0 ? sanitized : null;
}

function readTopIssues(record: Record<string, unknown>): string[] {
  const candidates = [
    record.top_issues,
    record.topIssues,
    record.issues,
    record.findings,
  ];
  for (const candidate of candidates) {
    if (!Array.isArray(candidate)) {
      continue;
    }
    const issues: string[] = [];
    for (const entry of candidate) {
      const label = issueLabel(entry);
      if (label !== null) {
        issues.push(label);
      }
      if (issues.length >= MAX_TOP_ISSUES) {
        break;
      }
    }
    return issues;
  }
  return [];
}

function scoreInRange(value: number): boolean {
  return value >= 0 && value <= 100;
}

export function parseWqtArtifact(raw: unknown): ValidationResult<WqtSnapshot> {
  const parsed = parseJsonIfString(raw);
  if (!isRecord(parsed)) {
    return { ok: false, reasons: ["invalid_wqt_artifact"] };
  }

  const score = readScore(parsed);
  if (score === null) {
    return { ok: false, reasons: ["missing_wqt_score"] };
  }
  if (!scoreInRange(score)) {
    return { ok: false, reasons: ["invalid_wqt_score"] };
  }

  const previous = readPreviousScore(parsed);
  if (previous !== null && !scoreInRange(previous)) {
    return { ok: false, reasons: ["invalid_wqt_previous_score"] };
  }

  const providedDelta = readDelta(parsed);
  const delta =
    providedDelta !== null
      ? providedDelta
      : previous !== null
        ? Number((score - previous).toFixed(2))
        : 0;

  return {
    ok: true,
    value: {
      score,
      previous_score: previous,
      delta,
      top_issues: readTopIssues(parsed),
      source: "wqt_artifact",
    },
  };
}

function httpsOk(status: number | null, error: string | null): boolean {
  if (error !== null || status === null) {
    return false;
  }
  return status >= 200 && status < 400;
}

export async function probeHttpsAvailability(
  url: string,
  options: {
    fetchImpl?: FetchLike;
    now?: () => number;
    probedAt?: string;
    timeoutMs?: number;
    fixture?: {
      status_code: number | null;
      latency_ms: number;
      error: string | null;
    };
  } = {},
): Promise<HttpsProbeResult> {
  const probedAt = options.probedAt ?? new Date().toISOString();
  if (options.fixture) {
    return {
      url,
      ok: httpsOk(options.fixture.status_code, options.fixture.error),
      status_code: options.fixture.status_code,
      latency_ms: options.fixture.latency_ms,
      error: options.fixture.error,
      probed_at: probedAt,
    };
  }

  const fetchImpl = options.fetchImpl ?? defaultFetch;
  const now = options.now ?? Date.now;
  const timeoutMs = options.timeoutMs ?? DEFAULT_HTTPS_TIMEOUT_MS;
  const started = now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(url, {
      method: "GET",
      redirect: "follow",
      signal: controller.signal,
    });
    const latency = Math.max(0, now() - started);
    return {
      url,
      ok: httpsOk(response.status, null),
      status_code: response.status,
      latency_ms: latency,
      error: null,
      probed_at: probedAt,
    };
  } catch (error) {
    const latency = Math.max(0, now() - started);
    const message =
      error instanceof Error && error.name === "AbortError"
        ? "https_timeout"
        : error instanceof Error
          ? sanitizePlainText(error.message) || "https_probe_failed"
          : "https_probe_failed";
    return {
      url,
      ok: false,
      status_code: null,
      latency_ms: latency,
      error: message,
      probed_at: probedAt,
    };
  } finally {
    clearTimeout(timer);
  }
}

async function defaultFetch(
  input: string,
  init?: { method?: string; redirect?: "follow" | "manual" | "error"; signal?: AbortSignal },
): Promise<{ status: number }> {
  const response = await fetch(input, init);
  return { status: response.status };
}

export function daysUntilExpiry(expiresAt: string, nowIso: string): number | null {
  const expires = Date.parse(expiresAt);
  const now = Date.parse(nowIso);
  if (Number.isNaN(expires) || Number.isNaN(now)) {
    return null;
  }
  return Math.floor((expires - now) / 86_400_000);
}

export function sslSeverityForDays(daysRemaining: number | null): SslSeverity {
  if (daysRemaining === null) {
    return "unknown";
  }
  if (daysRemaining < SSL_CRITICAL_DAYS) {
    return "critical";
  }
  if (daysRemaining < SSL_WARNING_DAYS) {
    return "warning";
  }
  return "ok";
}

export async function inspectSslExpiry(
  domain: string,
  options: {
    tlsProbe?: TlsProbe;
    now?: string;
    fixture?: { expires_at: string; issuer: string | null };
  } = {},
): Promise<SslCertResult> {
  const nowIso = options.now ?? new Date().toISOString();
  try {
    const info = options.fixture
      ? options.fixture
      : await (options.tlsProbe ?? defaultTlsProbe)(domain);
    const daysRemaining = daysUntilExpiry(info.expires_at, nowIso);
    const severity = sslSeverityForDays(daysRemaining);
    return {
      domain,
      valid: daysRemaining !== null && daysRemaining >= 0,
      expires_at: info.expires_at,
      days_remaining: daysRemaining,
      severity,
      issuer: info.issuer,
      error: daysRemaining === null ? "invalid_certificate_expiry" : null,
    };
  } catch (error) {
    return {
      domain,
      valid: false,
      expires_at: null,
      days_remaining: null,
      severity: "unknown",
      issuer: null,
      error:
        error instanceof Error
          ? sanitizePlainText(error.message) || "tls_probe_failed"
          : "tls_probe_failed",
    };
  }
}

export async function defaultTlsProbe(domain: string): Promise<{
  expires_at: string;
  issuer: string | null;
}> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      {
        host: domain,
        port: 443,
        servername: domain,
        timeout: 8000,
      },
      () => {
        const cert = socket.getPeerCertificate();
        socket.end();
        if (!cert || typeof cert.valid_to !== "string" || cert.valid_to.length === 0) {
          reject(new Error("missing_certificate"));
          return;
        }
        const expires = new Date(cert.valid_to);
        if (Number.isNaN(expires.getTime())) {
          reject(new Error("invalid_certificate_expiry"));
          return;
        }
        const issuerOrg =
          cert.issuer && typeof cert.issuer.O === "string" ? cert.issuer.O : null;
        resolve({
          expires_at: expires.toISOString(),
          issuer: issuerOrg,
        });
      },
    );
    socket.on("error", (error) => {
      reject(error);
    });
    socket.on("timeout", () => {
      socket.destroy();
      reject(new Error("tls_timeout"));
    });
  });
}

export function evaluateReputationDelta(
  current: ReputationSnapshot,
  previous: ReputationSnapshot | null,
): ReputationDelta {
  if (previous === null) {
    return {
      previous: null,
      current,
      review_count_delta: 0,
      rating_delta: 0,
    };
  }
  return {
    previous,
    current,
    review_count_delta: current.review_count - previous.review_count,
    rating_delta: Number((current.average_rating - previous.average_rating).toFixed(2)),
  };
}

export function uptimePctFromSamples(
  samples: readonly boolean[] | null,
  latest: HttpsProbeResult,
): number {
  if (samples && samples.length > 0) {
    const successes = samples.filter((sample) => sample).length;
    return Number(((successes / samples.length) * 100).toFixed(2));
  }
  return latest.ok ? 100 : 0;
}
