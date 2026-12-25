import {
  isBillingRail,
  isPackageSku,
  type BillingRail,
  type PackageSku,
} from "./packages.js";
import { sanitizePlainText } from "./escape.js";

export const OPERATION_REF_PATTERN = /^[a-zA-Z0-9_][a-zA-Z0-9._-]*$/;
export const ISO_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;
export const BILLING_PERIOD_PATTERN = /^\d{4}-\d{2}$/;
export const MAX_OPERATION_REF_LENGTH = 100;
export const MAX_TEXT_LENGTH = 4000;
export const MAX_SHORT_TEXT_LENGTH = 200;

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; reasons: string[] };

export interface ClientOnboardingInput {
  operation_ref: string;
  client_name: string;
  contact_name: string;
  package_sku: PackageSku;
  billing_rail: BillingRail;
  start_date: string;
  target_launch_date: string;
  custom_notes?: string;
}

export interface MonthlyProofOfValueInput {
  operation_ref: string;
  client_name: string;
  domain: string;
  billing_period: string;
  uptime_pct: number;
  wqt_quality_score: number;
  wqt_quality_delta: number;
  ssl_security_summary: string;
  review_count: number;
  rating_delta: number;
  completed_care_tasks: string[];
  next_month_priorities: string[];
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

export function isIsoDate(value: string): boolean {
  if (!ISO_DATE_PATTERN.test(value)) {
    return false;
  }
  const parsed = new Date(`${value}T00:00:00.000Z`);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString().startsWith(value);
}

export function isBillingPeriod(value: string): boolean {
  if (!BILLING_PERIOD_PATTERN.test(value)) {
    return false;
  }
  const month = Number.parseInt(value.slice(5, 7), 10);
  return month >= 1 && month <= 12;
}

export function normalizeDomain(value: string): string | null {
  const trimmed = sanitizePlainText(value).toLowerCase();
  if (trimmed.length < 1 || trimmed.length > MAX_SHORT_TEXT_LENGTH) {
    return null;
  }
  let host = trimmed;
  if (host.startsWith("https://") || host.startsWith("http://")) {
    try {
      host = new URL(host).hostname;
    } catch {
      return null;
    }
  }
  host = host.replace(/\.$/, "");
  if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(host)) {
    return null;
  }
  return host;
}

function readStringList(
  reasons: string[],
  field: string,
  value: unknown,
): string[] | null {
  if (!Array.isArray(value)) {
    reasons.push(`missing_${field}`);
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

export function validateOnboardingInput(
  raw: unknown,
): ValidationResult<ClientOnboardingInput> {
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
  if (
    operationRef !== null &&
    !OPERATION_REF_PATTERN.test(operationRef)
  ) {
    reasons.push("invalid_operation_ref");
  }

  const clientName = requireText(
    reasons,
    "client_name",
    raw.client_name,
    MAX_SHORT_TEXT_LENGTH,
  );
  const contactName = requireText(
    reasons,
    "contact_name",
    raw.contact_name,
    MAX_SHORT_TEXT_LENGTH,
  );

  const skuRaw = readString(raw.package_sku);
  let packageSku: PackageSku | null = null;
  if (skuRaw === null || sanitizePlainText(skuRaw) === "") {
    reasons.push("missing_package_sku");
  } else {
    const sku = sanitizePlainText(skuRaw);
    if (!isPackageSku(sku)) {
      reasons.push("invalid_package_sku");
    } else {
      packageSku = sku;
    }
  }

  const railRaw = readString(raw.billing_rail);
  let billingRail: BillingRail | null = null;
  if (railRaw === null || sanitizePlainText(railRaw) === "") {
    reasons.push("missing_billing_rail");
  } else {
    const rail = sanitizePlainText(railRaw);
    if (!isBillingRail(rail)) {
      reasons.push("invalid_billing_rail");
    } else {
      billingRail = rail;
    }
  }

  const startDate = requireText(reasons, "start_date", raw.start_date, 10);
  if (startDate !== null && !isIsoDate(startDate)) {
    reasons.push("invalid_start_date");
  }
  const launchDate = requireText(
    reasons,
    "target_launch_date",
    raw.target_launch_date,
    10,
  );
  if (launchDate !== null && !isIsoDate(launchDate)) {
    reasons.push("invalid_target_launch_date");
  }
  if (
    startDate !== null &&
    launchDate !== null &&
    isIsoDate(startDate) &&
    isIsoDate(launchDate) &&
    launchDate < startDate
  ) {
    reasons.push("launch_before_start");
  }

  let customNotes: string | undefined;
  if (raw.custom_notes !== undefined && raw.custom_notes !== null) {
    const notes = readString(raw.custom_notes);
    if (notes === null) {
      reasons.push("invalid_custom_notes");
    } else {
      const sanitized = sanitizePlainText(notes);
      if (sanitized.length > MAX_TEXT_LENGTH) {
        reasons.push("invalid_custom_notes");
      } else if (sanitized.length > 0) {
        customNotes = sanitized;
      }
    }
  }

  if (reasons.length > 0) {
    return { ok: false, reasons };
  }

  const value: ClientOnboardingInput = {
    operation_ref: operationRef!,
    client_name: clientName!,
    contact_name: contactName!,
    package_sku: packageSku!,
    billing_rail: billingRail!,
    start_date: startDate!,
    target_launch_date: launchDate!,
  };
  if (customNotes !== undefined) {
    value.custom_notes = customNotes;
  }
  return { ok: true, value };
}

export function validateProofOfValueInput(
  raw: unknown,
): ValidationResult<MonthlyProofOfValueInput> {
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
  if (
    operationRef !== null &&
    !OPERATION_REF_PATTERN.test(operationRef)
  ) {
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

  const uptime = readNumber(raw.uptime_pct);
  if (raw.uptime_pct === undefined || raw.uptime_pct === null) {
    reasons.push("missing_uptime_pct");
  } else if (uptime === null || uptime < 0 || uptime > 100) {
    reasons.push("invalid_uptime_pct");
  }

  const quality = readNumber(raw.wqt_quality_score);
  if (raw.wqt_quality_score === undefined || raw.wqt_quality_score === null) {
    reasons.push("missing_wqt_quality_score");
  } else if (quality === null || quality < 0 || quality > 100) {
    reasons.push("invalid_wqt_quality_score");
  }

  const qualityDelta = readNumber(raw.wqt_quality_delta);
  if (raw.wqt_quality_delta === undefined || raw.wqt_quality_delta === null) {
    reasons.push("missing_wqt_quality_delta");
  } else if (qualityDelta === null) {
    reasons.push("invalid_wqt_quality_delta");
  }

  const sslSummary = requireText(
    reasons,
    "ssl_security_summary",
    raw.ssl_security_summary,
    MAX_TEXT_LENGTH,
  );

  const reviewCount = readNumber(raw.review_count);
  if (raw.review_count === undefined || raw.review_count === null) {
    reasons.push("missing_review_count");
  } else if (
    reviewCount === null ||
    !Number.isInteger(reviewCount) ||
    reviewCount < 0
  ) {
    reasons.push("invalid_review_count");
  }

  const ratingDelta = readNumber(raw.rating_delta);
  if (raw.rating_delta === undefined || raw.rating_delta === null) {
    reasons.push("missing_rating_delta");
  } else if (ratingDelta === null) {
    reasons.push("invalid_rating_delta");
  }

  const tasks = readStringList(
    reasons,
    "completed_care_tasks",
    raw.completed_care_tasks,
  );
  const priorities = readStringList(
    reasons,
    "next_month_priorities",
    raw.next_month_priorities,
  );

  if (reasons.length > 0) {
    return { ok: false, reasons };
  }

  return {
    ok: true,
    value: {
      operation_ref: operationRef!,
      client_name: clientName!,
      domain: domain!,
      billing_period: billingPeriod!,
      uptime_pct: uptime!,
      wqt_quality_score: quality!,
      wqt_quality_delta: qualityDelta!,
      ssl_security_summary: sslSummary!,
      review_count: reviewCount!,
      rating_delta: ratingDelta!,
      completed_care_tasks: tasks!,
      next_month_priorities: priorities!,
    },
  };
}
