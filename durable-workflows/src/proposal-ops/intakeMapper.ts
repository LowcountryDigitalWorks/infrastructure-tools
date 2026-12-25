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

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; reasons: string[] };

export interface ProposalRequest {
  operation_ref: string;
  client_name: string;
  contact_name: string;
  package_sku: PackageSku;
  scope_summary: string;
  start_date: string;
  target_date: string;
  email?: string;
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

function firstString(
  sources: Array<Record<string, unknown>>,
  keys: string[],
): string | undefined {
  for (const source of sources) {
    for (const key of keys) {
      const value = source[key];
      if (typeof value === "string" && sanitizePlainText(value) !== "") {
        return value;
      }
      if (typeof value === "number" && Number.isFinite(value)) {
        return String(value);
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

function flattenFormaloo(raw: Record<string, unknown>): Record<string, unknown> {
  const parsed = parseFormalooWebhookPayload(raw);
  const data = parsed?.data ?? (isRecord(raw.data) ? raw.data : {});
  const readable = parsed?.readable_data ?? (isRecord(raw.readable_data) ? raw.readable_data : {});
  const rendered = parsed?.rendered_data ?? (Array.isArray(raw.rendered_data) ? raw.rendered_data.filter(isRecord) : []);

  const fromRendered = (alias: string): string | undefined =>
    renderedAliasValue(rendered, alias);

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
    ]);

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

  assign("client_name", ["client_name", "Client name", "Company", "Business name"], ["client_name"]);
  assign("contact_name", ["contact_name", "Contact name", "Full Name", "Name"], ["contact_name"]);
  assign("email", ["email", "Email", "Email address"], ["email"]);
  assign("package_sku", ["package_sku", "Package SKU", "Package", "package"], ["package_sku"]);
  assign("scope_summary", ["scope_summary", "Scope", "Summary", "Project summary", "Message"], ["scope_summary", "summary"]);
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
  if (typeof raw.form_id === "string") {
    flattened.form_id = raw.form_id;
  } else if (parsed) {
    flattened.form_id = LAB_FORM_ID;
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

export function mapIntakeToProposalRequest(
  raw: unknown,
): ValidationResult<ProposalRequest> {
  if (!isRecord(raw)) {
    return { ok: false, reasons: ["invalid_payload"] };
  }

  const source = looksLikeFormaloo(raw) ? flattenFormaloo(raw) : raw;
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

  const skuRaw = readString(source.package_sku);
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

  const startDate = requireText(reasons, "start_date", source.start_date, 10);
  if (startDate !== null && !isIsoDate(startDate)) {
    reasons.push("invalid_start_date");
  }
  const targetDate = requireText(
    reasons,
    "target_date",
    source.target_date ?? source.target_launch_date,
    10,
  );
  if (targetDate !== null && !isIsoDate(targetDate)) {
    reasons.push("invalid_target_date");
  }
  if (
    startDate !== null &&
    targetDate !== null &&
    isIsoDate(startDate) &&
    isIsoDate(targetDate) &&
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
    const kindRaw = readString(source.payment_kind);
    if (kindRaw === null) {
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
    const notes = readString(source.custom_notes);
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
    start_date: startDate!,
    target_date: targetDate!,
  };
  if (email !== undefined) value.email = email;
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
