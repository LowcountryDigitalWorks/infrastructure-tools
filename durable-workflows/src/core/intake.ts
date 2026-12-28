import {
  formalooDedupeKey,
  parseFormalooWebhookPayload,
  renderedAliasValue,
} from "./formalooWebhook.js";
import {
  LAB_OPERATION_FIELD_ALIAS,
  LAB_OPERATION_FIELD_SLUG,
} from "./operationKey.js";
import {
  EVENT_ID_PATTERN,
  MAX_EVENT_ID_LENGTH,
  type BudgetRange,
  type IntakeKind,
  type IntakePayload,
  type ProjectType,
  type WorkflowEventContract,
} from "./types.js";

export type IntakeRejectionReason =
  | "invalid_json"
  | "invalid_event_envelope"
  | "invalid_event_id"
  | "invalid_idempotency_key"
  | "invalid_source"
  | "invalid_workspace_id"
  | "invalid_form_id"
  | "invalid_revision"
  | "invalid_received_at"
  | "payload_not_object"
  | "missing_intake_kind"
  | "invalid_intake_kind"
  | "missing_client_name"
  | "invalid_client_name"
  | "missing_email"
  | "invalid_email"
  | "invalid_phone"
  | "invalid_company"
  | "missing_project_type"
  | "invalid_project_type"
  | "missing_summary"
  | "invalid_summary"
  | "invalid_budget_range"
  | "invalid_notes"
  | "invalid_operation_ref"
  | "unsafe_content"
  | "unsupported_formaloo_event";

export type IntakeValidationResult =
  | {
      ok: true;
      event: WorkflowEventContract;
      normalized: IntakePayload;
    }
  | { ok: false; reasons: IntakeRejectionReason[] };

const INTAKE_KINDS = new Set<IntakeKind>(["synthetic", "client"]);
const PROJECT_TYPES = new Set<ProjectType>([
  "website",
  "automation",
  "operations",
  "other",
]);
const BUDGET_RANGES = new Set<BudgetRange>([
  "under_5k",
  "5k_15k",
  "15k_plus",
  "unspecified",
]);

const EMAIL_PATTERN = /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/;
const PHONE_PATTERN = /^\+?[0-9 ()-]{7,20}$/;
const SAFE_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
const CONTROL_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;
const CONTROL_CHARS_TEST = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;

export interface FormalooWebhookContext {
  workspace_id: string;
  form_id: string;
  received_at: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function sanitizeText(value: string): string {
  return value.replaceAll(CONTROL_CHARS, "").trim();
}

function hasHtmlTag(value: string): boolean {
  const start = value.indexOf("<");
  if (start === -1) {
    return false;
  }
  return value.indexOf(">", start + 1) !== -1;
}

function hasUnsafeContent(value: string): boolean {
  return CONTROL_CHARS_TEST.test(value) || hasHtmlTag(value);
}

function readString(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

export function parseJsonBody(rawBody: string): unknown | null {
  try {
    return JSON.parse(rawBody) as unknown;
  } catch {
    return null;
  }
}

function mapReadable(
  readable: Record<string, unknown>,
  keys: string[],
): string | undefined {
  for (const key of keys) {
    const value = readable[key];
    if (typeof value === "string" && value.trim() !== "") {
      return value;
    }
  }
  return undefined;
}

export async function mapFormalooWebhookToEvent(
  body: Record<string, unknown>,
  context: FormalooWebhookContext,
): Promise<WorkflowEventContract | null> {
  const parsed = parseFormalooWebhookPayload(body);
  if (parsed === null) {
    return null;
  }

  const operationRef =
    (typeof parsed.data[LAB_OPERATION_FIELD_SLUG] === "string"
      ? parsed.data[LAB_OPERATION_FIELD_SLUG]
      : undefined) ??
    renderedAliasValue(parsed.rendered_data, LAB_OPERATION_FIELD_ALIAS) ??
    mapReadable(parsed.readable_data, [
      "Synthetic operation reference",
      "operation_ref",
    ]);

  const payload: Record<string, unknown> = {
    intake_kind: "synthetic",
    client_name:
      mapReadable(parsed.readable_data, ["Client name", "Full Name", "Name"]) ??
      "LDW LAB synthetic intake",
    email:
      mapReadable(parsed.readable_data, ["Email", "Email address"]) ??
      "synthetic@example.invalid",
    project_type: "other",
    summary:
      mapReadable(parsed.readable_data, ["Summary", "Notes", "Message"]) ??
      `Formaloo ${parsed.event_type} ${parsed.slug}`,
    operation_ref: operationRef && operationRef.trim() !== "" ? operationRef : parsed.slug,
  };

  const phone = mapReadable(parsed.readable_data, ["Phone Number", "Phone"]);
  if (phone) {
    payload.phone = phone;
  }
  const company = mapReadable(parsed.readable_data, ["Company"]);
  if (company) {
    payload.company = company;
  }

  const updatedAt = parsed.updated_at ?? parsed.created_at ?? context.received_at;
  const dedupe = await formalooDedupeKey({
    formSlug: context.form_id,
    rowSlug: parsed.slug,
    eventType: parsed.event_type,
    updatedAt,
  });
  const workflowId = `fm_${dedupe.slice(0, 32)}`;
  const metadataEventId = parsed.event_id ?? parsed.slug;

  return {
    event_id: workflowId.slice(0, MAX_EVENT_ID_LENGTH),
    idempotency_key: `fm:${dedupe.slice(0, 120)}`,
    source: "formaloo",
    workspace_id: context.workspace_id,
    form_id: context.form_id,
    revision: parsed.event_type === "row_update" ? 2 : 1,
    payload: {
      ...payload,
      formaloo_event_id: metadataEventId,
      formaloo_row_slug: parsed.slug,
      formaloo_event_type: parsed.event_type,
      formaloo_updated_at: updatedAt,
    },
    received_at: context.received_at,
  };
}

function validateEventEnvelope(
  value: unknown,
  reasons: IntakeRejectionReason[],
): WorkflowEventContract | null {
  if (!isRecord(value)) {
    reasons.push("invalid_event_envelope");
    return null;
  }

  const eventId = readString(value.event_id);
  const idempotencyKey = readString(value.idempotency_key);
  const source = readString(value.source);
  const workspaceId = readString(value.workspace_id);
  const formId = readString(value.form_id);
  const receivedAt = readString(value.received_at);
  const revision = value.revision;

  if (
    !eventId ||
    eventId.length > MAX_EVENT_ID_LENGTH ||
    !EVENT_ID_PATTERN.test(eventId)
  ) {
    reasons.push("invalid_event_id");
  }
  if (!idempotencyKey || !SAFE_ID_PATTERN.test(idempotencyKey)) {
    reasons.push("invalid_idempotency_key");
  }
  if (!source || !SAFE_ID_PATTERN.test(source)) {
    reasons.push("invalid_source");
  }
  if (!workspaceId || !SAFE_ID_PATTERN.test(workspaceId)) {
    reasons.push("invalid_workspace_id");
  }
  if (!formId || !SAFE_ID_PATTERN.test(formId)) {
    reasons.push("invalid_form_id");
  }
  if (typeof revision !== "number" || !Number.isInteger(revision) || revision < 1) {
    reasons.push("invalid_revision");
  }
  if (!receivedAt || Number.isNaN(Date.parse(receivedAt))) {
    reasons.push("invalid_received_at");
  }
  if (!("payload" in value)) {
    reasons.push("payload_not_object");
  }

  if (reasons.length > 0 || !eventId || !idempotencyKey || !source || !workspaceId || !formId || !receivedAt || typeof revision !== "number") {
    return null;
  }

  return {
    event_id: eventId,
    idempotency_key: idempotencyKey,
    source,
    workspace_id: workspaceId,
    form_id: formId,
    revision,
    payload: value.payload,
    received_at: receivedAt,
  };
}

function validatePayload(
  payload: unknown,
  reasons: IntakeRejectionReason[],
): IntakePayload | null {
  if (!isRecord(payload)) {
    reasons.push("payload_not_object");
    return null;
  }

  const intakeKindRaw = payload.intake_kind;
  if (intakeKindRaw === undefined) {
    reasons.push("missing_intake_kind");
  } else if (typeof intakeKindRaw !== "string" || !INTAKE_KINDS.has(intakeKindRaw as IntakeKind)) {
    reasons.push("invalid_intake_kind");
  }

  const clientNameRaw = readString(payload.client_name);
  if (clientNameRaw === null) {
    reasons.push("missing_client_name");
  }
  const emailRaw = readString(payload.email);
  if (emailRaw === null) {
    reasons.push("missing_email");
  }
  const projectTypeRaw = payload.project_type;
  if (projectTypeRaw === undefined) {
    reasons.push("missing_project_type");
  } else if (
    typeof projectTypeRaw !== "string" ||
    !PROJECT_TYPES.has(projectTypeRaw as ProjectType)
  ) {
    reasons.push("invalid_project_type");
  }
  const summaryRaw = readString(payload.summary);
  if (summaryRaw === null) {
    reasons.push("missing_summary");
  }

  const clientName = clientNameRaw === null ? "" : sanitizeText(clientNameRaw);
  const email = emailRaw === null ? "" : sanitizeText(emailRaw).toLowerCase();
  const summary = summaryRaw === null ? "" : sanitizeText(summaryRaw);

  if (clientNameRaw !== null) {
    if (hasUnsafeContent(clientNameRaw) || clientName.length < 1 || clientName.length > 120) {
      reasons.push(hasUnsafeContent(clientNameRaw) ? "unsafe_content" : "invalid_client_name");
    }
  }
  if (emailRaw !== null) {
    if (hasUnsafeContent(emailRaw) || !EMAIL_PATTERN.test(email) || email.length > 254) {
      reasons.push(hasUnsafeContent(emailRaw) ? "unsafe_content" : "invalid_email");
    }
  }
  if (summaryRaw !== null) {
    if (hasUnsafeContent(summaryRaw) || summary.length < 1 || summary.length > 2000) {
      reasons.push(hasUnsafeContent(summaryRaw) ? "unsafe_content" : "invalid_summary");
    }
  }

  let phone: string | undefined;
  if (payload.phone !== undefined) {
    const phoneRaw = readString(payload.phone);
    if (phoneRaw === null || hasUnsafeContent(phoneRaw) || !PHONE_PATTERN.test(sanitizeText(phoneRaw))) {
      reasons.push(phoneRaw !== null && hasUnsafeContent(phoneRaw) ? "unsafe_content" : "invalid_phone");
    } else {
      phone = sanitizeText(phoneRaw);
    }
  }

  let company: string | undefined;
  if (payload.company !== undefined) {
    const companyRaw = readString(payload.company);
    if (companyRaw === null) {
      reasons.push("invalid_company");
    } else {
      const sanitized = sanitizeText(companyRaw);
      if (hasUnsafeContent(companyRaw) || sanitized.length < 1 || sanitized.length > 160) {
        reasons.push(hasUnsafeContent(companyRaw) ? "unsafe_content" : "invalid_company");
      } else {
        company = sanitized;
      }
    }
  }

  let budget: BudgetRange | undefined;
  if (payload.budget_range !== undefined) {
    if (
      typeof payload.budget_range !== "string" ||
      !BUDGET_RANGES.has(payload.budget_range as BudgetRange)
    ) {
      reasons.push("invalid_budget_range");
    } else {
      budget = payload.budget_range as BudgetRange;
    }
  }

  let notes: string | undefined;
  if (payload.notes !== undefined) {
    const notesRaw = readString(payload.notes);
    if (notesRaw === null) {
      reasons.push("invalid_notes");
    } else {
      const sanitized = sanitizeText(notesRaw);
      if (hasUnsafeContent(notesRaw) || sanitized.length > 4000) {
        reasons.push(hasUnsafeContent(notesRaw) ? "unsafe_content" : "invalid_notes");
      } else {
        notes = sanitized;
      }
    }
  }

  let operationRef: string | undefined;
  if (payload.operation_ref !== undefined) {
    const refRaw = readString(payload.operation_ref);
    const sanitized = refRaw === null ? "" : sanitizeText(refRaw);
    if (
      refRaw === null ||
      sanitized.length < 1 ||
      sanitized.length > 128
    ) {
      reasons.push("invalid_operation_ref");
    } else {
      operationRef = sanitized;
    }
  }

  if (reasons.length > 0) {
    return null;
  }

  const normalized: IntakePayload = {
    intake_kind: intakeKindRaw as IntakeKind,
    client_name: clientName,
    email,
    project_type: projectTypeRaw as ProjectType,
    summary,
  };
  if (phone !== undefined) normalized.phone = phone;
  if (company !== undefined) normalized.company = company;
  if (budget !== undefined) normalized.budget_range = budget;
  if (notes !== undefined) normalized.notes = notes;
  if (operationRef !== undefined) normalized.operation_ref = operationRef;
  return normalized;
}

export async function validateAndNormalizeIntake(
  rawBody: string,
  receivedAt: string,
  formalooContext?: FormalooWebhookContext,
): Promise<IntakeValidationResult> {
  const parsed = parseJsonBody(rawBody);
  if (parsed === null) {
    return { ok: false, reasons: ["invalid_json"] };
  }

  let envelopeSource: unknown = parsed;
  if (isRecord(parsed) && typeof parsed.event_type === "string") {
    if (!formalooContext) {
      return { ok: false, reasons: ["unsupported_formaloo_event"] };
    }
    const mapped = await mapFormalooWebhookToEvent(parsed, {
      ...formalooContext,
      received_at: receivedAt,
    });
    if (mapped === null) {
      return { ok: false, reasons: ["unsupported_formaloo_event"] };
    }
    envelopeSource = mapped;
  } else if (isRecord(parsed) && parsed.received_at === undefined) {
    envelopeSource = { ...parsed, received_at: receivedAt };
  }

  const reasons: IntakeRejectionReason[] = [];
  const event = validateEventEnvelope(envelopeSource, reasons);
  if (event === null) {
    return { ok: false, reasons: uniqueReasons(reasons) };
  }

  const normalized = validatePayload(event.payload, reasons);
  if (normalized === null) {
    return { ok: false, reasons: uniqueReasons(reasons) };
  }

  return {
    ok: true,
    event: { ...event, payload: normalized, received_at: event.received_at || receivedAt },
    normalized,
  };
}

function uniqueReasons(reasons: IntakeRejectionReason[]): IntakeRejectionReason[] {
  return [...new Set(reasons)];
}

export function intakePayloadToFormalooFields(
  payload: IntakePayload,
): Record<string, unknown> {
  const fields: Record<string, unknown> = {
    intake_kind: payload.intake_kind,
    client_name: payload.client_name,
    email: payload.email,
    project_type: payload.project_type,
    summary: payload.summary,
  };
  if (payload.phone !== undefined) fields.phone = payload.phone;
  if (payload.company !== undefined) fields.company = payload.company;
  if (payload.budget_range !== undefined) fields.budget_range = payload.budget_range;
  if (payload.notes !== undefined) fields.notes = payload.notes;
  if (payload.operation_ref !== undefined) {
    fields.operation_ref = payload.operation_ref;
    fields[LAB_OPERATION_FIELD_SLUG] = payload.operation_ref;
  }
  return fields;
}
