import {
  parseFormalooWebhookPayload,
  renderedAliasValue,
} from "../core/formalooWebhook.js";
import {
  LAB_OPERATION_FIELD_ALIAS,
  LAB_OPERATION_FIELD_SLUG,
} from "../core/operationKey.js";
import { LAB_FORM_ID, LAB_WORKSPACE_ID } from "../core/workflowContract.js";
import { sanitizePlainText } from "./escape.js";
import {
  isPackageSku,
  isPaymentKind,
  type PackageSku,
  type PaymentKind,
} from "./packages.js";

export const OPERATION_REF_PATTERN = /^[a-zA-Z0-9_][a-zA-Z0-9._-]*$/;
export const ISO_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;
export const MAX_OPERATION_REF_LENGTH = 100;
export const MAX_TEXT_LENGTH = 4000;
export const MAX_SHORT_TEXT_LENGTH = 200;

export const LIVE_COMMERCIAL_FORM_ID = "avkWEpSV";
export const LIVE_COMMERCIAL_FORM_URL =
  "https://eddie-lowcountry.formaloo.me/o1whk7";

export const LIVE_SERVICE_NEEDED_CHOICES = [
  "Custom Website Build",
  "Website Care & Security Monitoring",
  "Early Founding Customer ($50/mo)",
  "Digital & AI Workflow Consulting",
  "Other / Not Sure Yet",
] as const;

export const LIVE_BUDGET_BAND_CHOICES = [
  "Under $1,000",
  "$1,000 – $3,000",
  "$3,000 – $7,500",
  "$7,500+",
  "Monthly retainer / Not sure",
] as const;

export const BUDGET_RANGES = [
  "under_1000",
  "1000_3000",
  "3000_7500",
  "7500_plus",
  "monthly_retainer_or_unsure",
] as const;
export type BudgetRange = (typeof BUDGET_RANGES)[number];

const SERVICE_NEEDED_TO_SKU: Record<string, PackageSku> = {
  "custom website build": "astro-site-build",
  "website care & security monitoring": "website-care",
  "early founding customer ($50/mo)": "founding-customer-50",
  "digital & ai workflow consulting": "ai-workflow-readiness",
  "other / not sure yet": "custom-engagement",
};

const BUDGET_BAND_TO_RANGE: Record<string, BudgetRange> = {
  "under $1,000": "under_1000",
  "under $1000": "under_1000",
  "$1,000 – $3,000": "1000_3000",
  "$1,000 - $3,000": "1000_3000",
  "$1000 – $3000": "1000_3000",
  "$1000 - $3000": "1000_3000",
  "$3,000 – $7,500": "3000_7500",
  "$3,000 - $7,500": "3000_7500",
  "$3000 – $7500": "3000_7500",
  "$3000 - $7500": "3000_7500",
  "$7,500+": "7500_plus",
  "$7500+": "7500_plus",
  "monthly retainer / not sure": "monthly_retainer_or_unsure",
};

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; reasons: string[] };

export interface ProposalRequest {
  operation_ref: string;
  client_name: string;
  contact_name: string;
  package_sku: PackageSku;
  scope_summary: string;
  start_date?: string;
  target_date?: string;
  email?: string;
  website_url?: string;
  target_timeline?: string;
  budget_range?: BudgetRange;
  deliverables?: string[];
  custom_notes?: string;
  eddie_approved_quote?: number;
  payment_kind?: PaymentKind;
  workspace_id?: string;
  form_id?: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readString(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function isIsoDate(value: string): boolean {
  if (!ISO_DATE_PATTERN.test(value)) {
    return false;
  }
  const parsed = new Date(`${value}T00:00:00.000Z`);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString().startsWith(value);
}

export function isBudgetRange(value: string): value is BudgetRange {
  return (BUDGET_RANGES as readonly string[]).includes(value);
}

function normalizeChoiceKey(value: string): string {
  return sanitizePlainText(value)
    .toLowerCase()
    .replaceAll("–", "-")
    .replaceAll("—", "-")
    .replaceAll(/\s+/g, " ");
}

function coerceFormalooText(value: unknown): string | undefined {
  if (typeof value === "string" && sanitizePlainText(value) !== "") {
    return value;
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    return String(value);
  }
  if (Array.isArray(value) && value.length > 0) {
    return coerceFormalooText(value[0]);
  }
  if (isRecord(value)) {
    return (
      coerceFormalooText(value.title) ??
      coerceFormalooText(value.label) ??
      coerceFormalooText(value.value) ??
      coerceFormalooText(value.slug)
    );
  }
  return undefined;
}

function firstString(
  sources: Array<Record<string, unknown>>,
  keys: string[],
): string | undefined {
  for (const source of sources) {
    for (const key of keys) {
      const coerced = coerceFormalooText(source[key]);
      if (coerced !== undefined) {
        return coerced;
      }
    }
  }
  return undefined;
}

function parseQuote(value: unknown): number | undefined | "invalid" {
  if (value === undefined || value === null || value === "") {
    return undefined;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value) || value < 0) {
      return "invalid";
    }
    return Math.round(value * 100) / 100;
  }
  if (typeof value !== "string") {
    return "invalid";
  }
  const cleaned = sanitizePlainText(value).replaceAll(/[$,]/g, "");
  if (cleaned === "") {
    return undefined;
  }
  const parsed = Number.parseFloat(cleaned);
  if (!Number.isFinite(parsed) || parsed < 0) {
    return "invalid";
  }
  return Math.round(parsed * 100) / 100;
}

function parseDeliverables(value: unknown): string[] | undefined | "invalid" {
  if (value === undefined || value === null || value === "") {
    return undefined;
  }
  if (Array.isArray(value)) {
    const items: string[] = [];
    for (const entry of value) {
      if (typeof entry !== "string") {
        return "invalid";
      }
      const sanitized = sanitizePlainText(entry);
      if (sanitized.length < 1 || sanitized.length > MAX_TEXT_LENGTH) {
        return "invalid";
      }
      items.push(sanitized);
    }
    return items;
  }
  if (typeof value === "string") {
    const items = value
      .split(/\r?\n|;/)
      .map((item) => sanitizePlainText(item.replace(/^[-*]\s*/, "")))
      .filter((item) => item.length > 0);
    if (items.some((item) => item.length > MAX_TEXT_LENGTH)) {
      return "invalid";
    }
    return items.length > 0 ? items : undefined;
  }
  return "invalid";
}

export function mapServiceNeededToSku(value: string): PackageSku | null {
  const sanitized = sanitizePlainText(value);
  if (isPackageSku(sanitized)) {
    return sanitized;
  }
  return SERVICE_NEEDED_TO_SKU[normalizeChoiceKey(sanitized)] ?? null;
}

export function mapBudgetBandToRange(value: string): BudgetRange | null {
  const sanitized = sanitizePlainText(value);
  if (isBudgetRange(sanitized)) {
    return sanitized;
  }
  const key = normalizeChoiceKey(sanitized);
  return BUDGET_BAND_TO_RANGE[key] ?? BUDGET_BAND_TO_RANGE[sanitized.toLowerCase()] ?? null;
}

function flattenFormaloo(raw: Record<string, unknown>): Record<string, unknown> {
  const parsed = parseFormalooWebhookPayload(raw);
  const data = parsed?.data ?? (isRecord(raw.data) ? raw.data : {});
  const readable = parsed?.readable_data ?? (isRecord(raw.readable_data) ? raw.readable_data : {});
  const rendered = parsed?.rendered_data ?? (Array.isArray(raw.rendered_data) ? raw.rendered_data.filter(isRecord) : []);

  const fromRendered = (alias: string): string | undefined =>
    renderedAliasValue(rendered, alias) ??
    (() => {
      for (const item of rendered) {
        if (item.alias === alias) {
          return coerceFormalooText(item.value) ?? coerceFormalooText(item.raw_value);
        }
      }
      return undefined;
    })();

  const operationRef =
    (typeof data[LAB_OPERATION_FIELD_SLUG] === "string"
      ? data[LAB_OPERATION_FIELD_SLUG]
      : undefined) ??
    (typeof data[`field_${LAB_OPERATION_FIELD_SLUG}`] === "string"
      ? data[`field_${LAB_OPERATION_FIELD_SLUG}`]
      : undefined) ??
    fromRendered(LAB_OPERATION_FIELD_ALIAS) ??
    firstString([readable, raw], [
      "operation_ref",
      "Synthetic operation reference",
      LAB_OPERATION_FIELD_SLUG,
    ]) ??
    parsed?.slug;

  const flattened: Record<string, unknown> = { ...raw };
  if (operationRef) {
    flattened.operation_ref = operationRef;
  }

  const assign = (field: string, keys: string[], aliases: string[] = []) => {
    if (flattened[field] !== undefined && flattened[field] !== null && flattened[field] !== "") {
      return;
    }
    for (const alias of aliases) {
      const renderedValue = fromRendered(alias);
      if (renderedValue) {
        flattened[field] = renderedValue;
        return;
      }
    }
    const mapped = firstString([data, readable, raw], keys);
    if (mapped) {
      flattened[field] = mapped;
    }
  };

  assign("client_name", ["client_name", "Client name", "Company", "Business name", "Business Name"], ["client_name"]);
  assign("contact_name", ["contact_name", "Contact name", "Contact Name", "Full Name", "Name"], ["contact_name"]);
  assign("email", ["email", "Email", "Email address"], ["email"]);
  assign("package_sku", ["package_sku", "Package SKU", "Package", "package"], ["package_sku"]);
  assign(
    "service_needed",
    ["service_needed", "Service needed", "Service Needed", "What service do you need?"],
    ["service_needed"],
  );
  assign("scope_summary", ["scope_summary", "Scope summary", "Scope", "Summary", "Project summary", "Message"], ["scope_summary", "summary"]);
  assign("website_url", ["website_url", "Website URL", "Website", "Current website"], ["website_url"]);
  assign(
    "target_timeline",
    ["target_timeline", "Target timeline", "Target Timeline", "Timeline"],
    ["target_timeline"],
  );
  assign("budget_range", ["budget_range", "Budget range"], ["budget_range"]);
  assign(
    "budget_band",
    ["budget_band", "Budget band", "Budget Band", "Budget"],
    ["budget_band"],
  );
  assign("start_date", ["start_date", "Start date"], ["start_date"]);
  assign("target_date", ["target_date", "target_launch_date", "Target date", "Target launch"], ["target_date"]);
  assign("custom_notes", ["custom_notes", "Notes", "Additional notes"], ["custom_notes"]);
  assign("payment_kind", ["payment_kind", "Payment kind", "Payment type"], ["payment_kind"]);
  assign(
    "eddie_approved_quote",
    ["eddie_approved_quote", "Approved quote", "Eddie approved quote"],
    ["eddie_approved_quote"],
  );
  if (flattened.deliverables === undefined) {
    const deliverables =
      raw.deliverables ??
      data.deliverables ??
      readable.Deliverables ??
      fromRendered("deliverables");
    if (deliverables !== undefined) {
      flattened.deliverables = deliverables;
    }
  }

  if (typeof raw.workspace_id === "string") {
    flattened.workspace_id = raw.workspace_id;
  } else if (parsed) {
    flattened.workspace_id = LAB_WORKSPACE_ID;
  }

  const formSlug =
    (typeof raw.form_id === "string" && raw.form_id) ||
    (isRecord(raw.form) && typeof raw.form.slug === "string" ? raw.form.slug : undefined) ||
    (typeof raw.form === "string" ? raw.form : undefined);
  if (formSlug) {
    flattened.form_id = formSlug;
  } else if (parsed) {
    flattened.form_id =
      firstString([data, readable, raw], ["service_needed", "budget_band", "website_url", "target_timeline"]) !==
      undefined
        ? LIVE_COMMERCIAL_FORM_ID
        : LAB_FORM_ID;
  }

  return flattened;
}

function looksLikeFormaloo(raw: Record<string, unknown>): boolean {
  return (
    typeof raw.event_type === "string" ||
    isRecord(raw.data) ||
    Array.isArray(raw.rendered_data) ||
    isRecord(raw.readable_data)
  );
}

function canonicalizeAliases(source: Record<string, unknown>): Record<string, unknown> {
  const canonical: Record<string, unknown> = { ...source };

  const packageRaw =
    coerceFormalooText(canonical.package_sku) ??
    coerceFormalooText(canonical.service_needed);
  if (packageRaw) {
    const sku = mapServiceNeededToSku(packageRaw);
    canonical.package_sku = sku ?? packageRaw;
  }

  const budgetRaw =
    coerceFormalooText(canonical.budget_range) ??
    coerceFormalooText(canonical.budget_band);
  if (budgetRaw) {
    const range = mapBudgetBandToRange(budgetRaw);
    canonical.budget_range = range ?? budgetRaw;
  }

  const website = coerceFormalooText(canonical.website_url);
  if (website) {
    canonical.website_url = website;
  }
  const timeline = coerceFormalooText(canonical.target_timeline);
  if (timeline) {
    canonical.target_timeline = timeline;
  }

  return canonical;
}

function requireText(
  reasons: string[],
  field: string,
  value: unknown,
  maxLength: number,
): string | null {
  const raw = coerceFormalooText(value) ?? readString(value);
  if (raw === null || raw === undefined) {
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

function optionalText(
  reasons: string[],
  field: string,
  value: unknown,
  maxLength: number,
): string | undefined {
  if (value === undefined || value === null || value === "") {
    return undefined;
  }
  const raw = coerceFormalooText(value) ?? readString(value);
  if (raw === null) {
    reasons.push(`invalid_${field}`);
    return undefined;
  }
  const sanitized = sanitizePlainText(raw);
  if (sanitized.length < 1) {
    return undefined;
  }
  if (sanitized.length > maxLength) {
    reasons.push(`invalid_${field}`);
    return undefined;
  }
  return sanitized;
}

export function mapIntakeToProposalRequest(
  raw: unknown,
): ValidationResult<ProposalRequest> {
  if (!isRecord(raw)) {
    return { ok: false, reasons: ["invalid_payload"] };
  }

  const flattened = looksLikeFormaloo(raw) ? flattenFormaloo(raw) : raw;
  const source = canonicalizeAliases(flattened);
  const reasons: string[] = [];

  const operationRef = requireText(
    reasons,
    "operation_ref",
    source.operation_ref,
    MAX_OPERATION_REF_LENGTH,
  );
  if (operationRef !== null && !OPERATION_REF_PATTERN.test(operationRef)) {
    reasons.push("invalid_operation_ref");
  }

  const clientName = requireText(
    reasons,
    "client_name",
    source.client_name,
    MAX_SHORT_TEXT_LENGTH,
  );
  const contactName = requireText(
    reasons,
    "contact_name",
    source.contact_name,
    MAX_SHORT_TEXT_LENGTH,
  );
  const scopeSummary = requireText(
    reasons,
    "scope_summary",
    source.scope_summary,
    MAX_TEXT_LENGTH,
  );

  const skuRaw = coerceFormalooText(source.package_sku) ?? readString(source.package_sku);
  let packageSku: PackageSku | null = null;
  if (skuRaw === null || skuRaw === undefined || sanitizePlainText(skuRaw) === "") {
    reasons.push("missing_package_sku");
  } else {
    const sku = mapServiceNeededToSku(skuRaw);
    if (sku === null) {
      reasons.push("invalid_package_sku");
    } else {
      packageSku = sku;
    }
  }

  const targetTimeline = optionalText(
    reasons,
    "target_timeline",
    source.target_timeline,
    MAX_SHORT_TEXT_LENGTH,
  );
  const websiteUrl = optionalText(
    reasons,
    "website_url",
    source.website_url,
    MAX_SHORT_TEXT_LENGTH,
  );

  let budgetRange: BudgetRange | undefined;
  if (source.budget_range !== undefined && source.budget_range !== null && source.budget_range !== "") {
    const budgetRaw = coerceFormalooText(source.budget_range);
    if (budgetRaw === undefined) {
      reasons.push("invalid_budget_range");
    } else {
      const mapped = mapBudgetBandToRange(budgetRaw);
      if (mapped === null) {
        reasons.push("invalid_budget_range");
      } else {
        budgetRange = mapped;
      }
    }
  }

  const startDateRaw = optionalText(reasons, "start_date", source.start_date, 10);
  let startDate: string | undefined;
  if (startDateRaw !== undefined) {
    if (!isIsoDate(startDateRaw)) {
      reasons.push("invalid_start_date");
    } else {
      startDate = startDateRaw;
    }
  } else if (targetTimeline === undefined) {
    reasons.push("missing_start_date");
  }

  const targetDateRaw = optionalText(
    reasons,
    "target_date",
    source.target_date ?? source.target_launch_date,
    10,
  );
  let targetDate: string | undefined;
  if (targetDateRaw !== undefined) {
    if (!isIsoDate(targetDateRaw)) {
      reasons.push("invalid_target_date");
    } else {
      targetDate = targetDateRaw;
    }
  } else if (targetTimeline === undefined) {
    reasons.push("missing_target_date");
  }

  if (
    startDate !== undefined &&
    targetDate !== undefined &&
    targetDate < startDate
  ) {
    reasons.push("target_before_start");
  }

  let email: string | undefined;
  if (source.email !== undefined && source.email !== null && source.email !== "") {
    const emailRaw = requireText(reasons, "email", source.email, MAX_SHORT_TEXT_LENGTH);
    if (emailRaw !== null) {
      email = emailRaw.toLowerCase();
    }
  }

  const quote = parseQuote(source.eddie_approved_quote);
  if (quote === "invalid") {
    reasons.push("invalid_eddie_approved_quote");
  }

  let paymentKind: PaymentKind | undefined;
  if (source.payment_kind !== undefined && source.payment_kind !== null && source.payment_kind !== "") {
    const kindRaw = coerceFormalooText(source.payment_kind) ?? readString(source.payment_kind);
    if (kindRaw === null || kindRaw === undefined) {
      reasons.push("invalid_payment_kind");
    } else {
      const kind = sanitizePlainText(kindRaw);
      if (!isPaymentKind(kind)) {
        reasons.push("invalid_payment_kind");
      } else {
        paymentKind = kind;
      }
    }
  }

  const deliverables = parseDeliverables(source.deliverables);
  if (deliverables === "invalid") {
    reasons.push("invalid_deliverables");
  }

  let customNotes: string | undefined;
  if (source.custom_notes !== undefined && source.custom_notes !== null) {
    const notes = coerceFormalooText(source.custom_notes) ?? readString(source.custom_notes);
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

  let workspaceId: string | undefined;
  if (typeof source.workspace_id === "string" && sanitizePlainText(source.workspace_id) !== "") {
    workspaceId = sanitizePlainText(source.workspace_id);
  }
  let formId: string | undefined;
  if (typeof source.form_id === "string" && sanitizePlainText(source.form_id) !== "") {
    formId = sanitizePlainText(source.form_id);
  }

  if (reasons.length > 0) {
    return { ok: false, reasons };
  }

  const value: ProposalRequest = {
    operation_ref: operationRef!,
    client_name: clientName!,
    contact_name: contactName!,
    package_sku: packageSku!,
    scope_summary: scopeSummary!,
  };
  if (startDate !== undefined) value.start_date = startDate;
  if (targetDate !== undefined) value.target_date = targetDate;
  if (email !== undefined) value.email = email;
  if (websiteUrl !== undefined) value.website_url = websiteUrl;
  if (targetTimeline !== undefined) value.target_timeline = targetTimeline;
  if (budgetRange !== undefined) value.budget_range = budgetRange;
  if (deliverables !== undefined && deliverables !== "invalid") {
    value.deliverables = deliverables;
  }
  if (customNotes !== undefined) value.custom_notes = customNotes;
  if (quote !== undefined && quote !== "invalid") {
    value.eddie_approved_quote = quote;
  }
  if (paymentKind !== undefined) value.payment_kind = paymentKind;
  if (workspaceId !== undefined) value.workspace_id = workspaceId;
  if (formId !== undefined) value.form_id = formId;
  return { ok: true, value };
}
