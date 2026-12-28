import { sha256Hex, timingSafeEqualBytes } from "./crypto.js";

export const FORMALOO_TOKEN_HEADER = "x-formaloo-token";
export const FORMALOO_EVENT_TYPES = [
  "form_submit",
  "row_update",
  "row_payment",
] as const;

export type FormalooEventType = (typeof FORMALOO_EVENT_TYPES)[number];

export type FormalooTokenFailure =
  | "missing_secret"
  | "missing_token"
  | "invalid_token";

export type FormalooTokenResult =
  | { ok: true }
  | { ok: false; reason: FormalooTokenFailure };

const encoder = new TextEncoder();

export function isFormalooEventType(value: unknown): value is FormalooEventType {
  return (
    typeof value === "string" &&
    (FORMALOO_EVENT_TYPES as readonly string[]).includes(value)
  );
}

export async function verifyFormalooWebhookToken(
  provided: string | null,
  secret: string | null | undefined,
): Promise<FormalooTokenResult> {
  if (!secret) {
    return { ok: false, reason: "missing_secret" };
  }
  if (provided === null || provided === "") {
    return { ok: false, reason: "missing_token" };
  }

  const left = await crypto.subtle.digest("SHA-256", encoder.encode(provided));
  const right = await crypto.subtle.digest("SHA-256", encoder.encode(secret));
  if (!timingSafeEqualBytes(new Uint8Array(left), new Uint8Array(right))) {
    return { ok: false, reason: "invalid_token" };
  }
  return { ok: true };
}

export function normalizeFieldSlug(slug: string): string {
  return slug.startsWith("field_") ? slug.slice("field_".length) : slug;
}

export function normalizeFieldMap(
  data: Record<string, unknown>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(data)) {
    out[normalizeFieldSlug(key)] = value;
  }
  return out;
}

export interface FormalooWebhookPayload {
  event_type: FormalooEventType;
  event_id: string | null;
  data: Record<string, unknown>;
  rendered_data: Array<Record<string, unknown>>;
  readable_data: Record<string, unknown>;
  created_at: string | null;
  updated_at: string | null;
  slug: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function parseFormalooWebhookPayload(
  value: unknown,
): FormalooWebhookPayload | null {
  if (!isRecord(value) || !isFormalooEventType(value.event_type)) {
    return null;
  }
  if (typeof value.slug !== "string" || value.slug.trim() === "") {
    return null;
  }
  const data = isRecord(value.data) ? normalizeFieldMap(value.data) : {};
  const rendered = Array.isArray(value.rendered_data)
    ? value.rendered_data.filter(isRecord)
    : [];
  const readable = isRecord(value.readable_data) ? value.readable_data : {};
  return {
    event_type: value.event_type,
    event_id: typeof value.event_id === "string" ? value.event_id : null,
    data,
    rendered_data: rendered,
    readable_data: readable,
    created_at: typeof value.created_at === "string" ? value.created_at : null,
    updated_at: typeof value.updated_at === "string" ? value.updated_at : null,
    slug: value.slug,
  };
}

export function renderedAliasValue(
  rendered: Array<Record<string, unknown>>,
  alias: string,
): string | undefined {
  for (const item of rendered) {
    if (item.alias === alias && typeof item.value === "string") {
      return item.value;
    }
    if (item.alias === alias && typeof item.raw_value === "string") {
      return item.raw_value;
    }
  }
  return undefined;
}

export async function formalooDedupeKey(input: {
  formSlug: string;
  rowSlug: string;
  eventType: string;
  updatedAt: string;
}): Promise<string> {
  return sha256Hex(
    `${input.formSlug}\n${input.rowSlug}\n${input.eventType}\n${input.updatedAt}`,
  );
}

export function redactSubmitCode<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((item) => redactSubmitCode(item)) as T;
  }
  if (typeof value === "object" && value !== null) {
    const out: Record<string, unknown> = {};
    for (const [key, nested] of Object.entries(value)) {
      out[key] = key === "submit_code" ? "[redacted]" : redactSubmitCode(nested);
    }
    return out as T;
  }
  return value;
}
