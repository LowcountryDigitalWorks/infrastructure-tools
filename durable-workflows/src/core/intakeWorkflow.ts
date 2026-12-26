import {
  createApprovalTokenPair,
  hashApprovalToken,
} from "./approvals.js";
import { randomId } from "./crypto.js";
import { sha256Hex } from "./crypto.js";
import { writeAndVerifyFormalooRecord } from "./formalooGatekeeper.js";
import {
  intakePayloadToFormalooFields,
  validateAndNormalizeIntake,
} from "./intake.js";
import { deriveOperationKey } from "./operationKey.js";
import {
  APPROVAL_EVENT_TYPE,
  APPROVAL_WAIT_TIMEOUT,
} from "./workflowContract.js";
import type {
  ApprovalDecision,
  FormalooClient,
  IntakePayload,
  ProcessedEventRecord,
  ReceiptStatus,
  StoredReceipt,
  WorkflowEventContract,
  WorkflowStore,
} from "./types.js";

export interface ApprovalEventPayload {
  decision: ApprovalDecision;
  approval_id: string;
}

export interface WorkflowRuntime {
  doStep<T>(name: string, fn: () => Promise<T>): Promise<T>;
  waitForApproval(
    name: string,
    timeout: string,
  ): Promise<ApprovalEventPayload>;
}

export interface IntakeWorkflowDeps {
  store: WorkflowStore;
  formaloo: FormalooClient;
  approvalSecret: string;
  nowIso?: () => string;
  nowSeconds?: () => number;
  onApprovalTokens?: (tokens: {
    workflow_id: string;
    approve_token: string;
    reject_token: string;
  }) => void;
}

export interface IntakeWorkflowParams {
  rawBody: string;
  event: WorkflowEventContract;
}

export interface IntakeWorkflowResult {
  receipt: StoredReceipt;
  approval_tokens?: {
    approve_token: string;
    reject_token: string;
  };
}

function nowIso(deps: IntakeWorkflowDeps): string {
  return deps.nowIso?.() ?? new Date().toISOString();
}

function buildReceipt(input: {
  workflowId: string;
  eventId: string;
  status: ReceiptStatus;
  createdAt: string;
  formalooRecordId?: string | null;
  readbackVerified?: boolean;
  ambiguousHoldReason?: string | null;
  completedAt?: string | null;
  normalized?: IntakePayload | null;
  expectedFields?: Record<string, unknown> | null;
}): StoredReceipt {
  return {
    receipt_id: `rcpt_${input.workflowId}`,
    workflow_id: input.workflowId,
    event_id: input.eventId,
    status: input.status,
    formaloo_record_id: input.formalooRecordId ?? null,
    readback_verified: input.readbackVerified ?? false,
    ambiguous_hold_reason: input.ambiguousHoldReason ?? null,
    completed_at: input.completedAt ?? null,
    normalized_payload_json: input.normalized
      ? JSON.stringify(input.normalized)
      : null,
    expected_fields_json: input.expectedFields
      ? JSON.stringify(input.expectedFields)
      : null,
    created_at: input.createdAt,
  };
}

export async function runIntakeWorkflow(
  deps: IntakeWorkflowDeps,
  runtime: WorkflowRuntime,
  params: IntakeWorkflowParams,
): Promise<IntakeWorkflowResult> {
  const workflowId = params.event.event_id;
  const createdAt = nowIso(deps);

  const validation = await runtime.doStep("validate-normalize", async () => {
    return validateAndNormalizeIntake(params.rawBody, params.event.received_at, {
      workspace_id: params.event.workspace_id,
      form_id: params.event.form_id,
      received_at: params.event.received_at,
    });
  });

  if (!validation.ok) {
    const receipt = buildReceipt({
      workflowId,
      eventId: params.event.event_id,
      status: "VALIDATION_FAILED",
      createdAt,
      completedAt: nowIso(deps),
      ambiguousHoldReason: validation.reasons.join(","),
    });
    await runtime.doStep("persist-validation-failure", async () => {
      await deps.store.upsertReceipt(receipt);
      return receipt;
    });
    return { receipt };
  }

  const tokens = await runtime.doStep("create-approval-request", async () => {
    const pair = await createApprovalTokenPair({
      secret: deps.approvalSecret,
      workflowId,
      nowSeconds: deps.nowSeconds?.() ?? Math.floor(Date.now() / 1000),
    });
    await deps.store.insertApprovalRequest({
      approval_id: pair.approval_id,
      workflow_id: workflowId,
      event_id: params.event.event_id,
      approve_token_hash: await hashApprovalToken(pair.approve_token),
      reject_token_hash: await hashApprovalToken(pair.reject_token),
      status: "pending",
      expires_at: pair.expires_at,
      consumed_at: null,
      decision: null,
      created_at: createdAt,
    });
    const awaiting = buildReceipt({
      workflowId,
      eventId: params.event.event_id,
      status: "AWAITING_APPROVAL",
      createdAt,
      normalized: validation.normalized,
    });
    await deps.store.upsertReceipt(awaiting);
    deps.onApprovalTokens?.({
      workflow_id: workflowId,
      approve_token: pair.approve_token,
      reject_token: pair.reject_token,
    });
    return pair;
  });

  let approval: ApprovalEventPayload;
  try {
    approval = await runtime.waitForApproval(
      APPROVAL_EVENT_TYPE,
      APPROVAL_WAIT_TIMEOUT,
    );
  } catch {
    const receipt = buildReceipt({
      workflowId,
      eventId: params.event.event_id,
      status: "APPROVAL_TIMEOUT",
      createdAt,
      completedAt: nowIso(deps),
      normalized: validation.normalized,
    });
    await runtime.doStep("persist-approval-timeout", async () => {
      await deps.store.upsertReceipt(receipt);
      return receipt;
    });
    return { receipt };
  }

  if (approval.decision === "rejected") {
    const receipt = buildReceipt({
      workflowId,
      eventId: params.event.event_id,
      status: "REJECTED",
      createdAt,
      completedAt: nowIso(deps),
      normalized: validation.normalized,
    });
    await runtime.doStep("persist-rejection", async () => {
      await deps.store.upsertReceipt(receipt);
      return receipt;
    });
    return { receipt };
  }

  const expectedFields = intakePayloadToFormalooFields(validation.normalized);
  if (validation.normalized.operation_ref) {
    const operationKey = await deriveOperationKey({
      workspace: params.event.workspace_id,
      form: params.event.form_id,
      operationKind: "create",
      logicalIdentity: validation.normalized.operation_ref,
    });
    expectedFields.Shq0yQ48 = operationKey;
    expectedFields.operation_ref = operationKey;
  }
  const gate = await runtime.doStep("formaloo-write-readback", async () => {
    return writeAndVerifyFormalooRecord(
      { client: deps.formaloo, store: deps.store },
      {
        operation: "create",
        workspaceId: params.event.workspace_id,
        formId: params.event.form_id,
        fields: expectedFields,
        ...(validation.normalized.operation_ref
          ? { logicalIdentity: validation.normalized.operation_ref }
          : {}),
      },
    );
  });

  const completedAt = nowIso(deps);
  const receipt =
    gate.status === "VERIFIED"
      ? buildReceipt({
          workflowId,
          eventId: params.event.event_id,
          status: "COMPLETED",
          createdAt,
          completedAt,
          formalooRecordId: gate.formaloo_record_id,
          readbackVerified: true,
          normalized: validation.normalized,
          expectedFields,
        })
      : buildReceipt({
          workflowId,
          eventId: params.event.event_id,
          status: "HELD",
          createdAt,
          completedAt,
          formalooRecordId: gate.formaloo_record_id,
          readbackVerified: false,
          ambiguousHoldReason: gate.ambiguous_hold_reason,
          normalized: validation.normalized,
          expectedFields,
        });

  await runtime.doStep("persist-receipt", async () => {
    await deps.store.upsertReceipt(receipt);
    return receipt;
  });

  return {
    receipt,
    approval_tokens: {
      approve_token: tokens.approve_token,
      reject_token: tokens.reject_token,
    },
  };
}

export type InboundEventDisposition =
  | { kind: "start"; record: ProcessedEventRecord }
  | { kind: "retry_start"; record: ProcessedEventRecord }
  | { kind: "duplicate"; record: ProcessedEventRecord }
  | { kind: "hold"; record: ProcessedEventRecord };

export function isWorkflowStartConfirmed(status: string): boolean {
  // Legacy "accepted" was written before a create was confirmed, so it is not proof of a start.
  return status === "started";
}

async function findExistingInboundEvent(
  store: WorkflowStore,
  event: WorkflowEventContract,
  payloadSha256: string,
): Promise<ProcessedEventRecord | null> {
  return (
    (await store.getProcessedEventByDedupeKey(event.idempotency_key)) ??
    (await store.getProcessedEventByIdempotencyKey(event.idempotency_key)) ??
    (await store.getProcessedEventByPayloadSha256(payloadSha256))
  );
}

function dispositionForExisting(
  record: ProcessedEventRecord,
): InboundEventDisposition {
  if (isWorkflowStartConfirmed(record.status)) {
    return { kind: "duplicate", record };
  }
  return { kind: "retry_start", record };
}

export async function recordInboundEvent(
  store: WorkflowStore,
  event: WorkflowEventContract,
  rawBody: string,
): Promise<InboundEventDisposition> {
  const payloadSha256 = await sha256Hex(rawBody);
  const existing = await findExistingInboundEvent(store, event, payloadSha256);
  if (existing) {
    return dispositionForExisting(existing);
  }
  const payload = event.payload;
  const payloadRecord =
    typeof payload === "object" && payload !== null
      ? (payload as Record<string, unknown>)
      : {};
  const record: ProcessedEventRecord = {
    dedupe_key: event.idempotency_key,
    event_id:
      typeof payloadRecord.formaloo_event_id === "string"
        ? payloadRecord.formaloo_event_id
        : event.event_id,
    idempotency_key: event.idempotency_key,
    payload_sha256: payloadSha256,
    source: event.source,
    workspace_id: event.workspace_id,
    form_id: event.form_id,
    row_slug:
      typeof payloadRecord.formaloo_row_slug === "string"
        ? payloadRecord.formaloo_row_slug
        : null,
    event_type:
      typeof payloadRecord.formaloo_event_type === "string"
        ? payloadRecord.formaloo_event_type
        : null,
    source_updated_at:
      typeof payloadRecord.formaloo_updated_at === "string"
        ? payloadRecord.formaloo_updated_at
        : null,
    revision: event.revision,
    payload_json: JSON.stringify(event.payload),
    received_at: event.received_at,
    workflow_id: event.event_id,
    status: "start_pending",
  };
  const inserted = await store.insertProcessedEvent(record);
  if (inserted === "duplicate") {
    const raced = await findExistingInboundEvent(store, event, payloadSha256);
    if (!raced) {
      // Insertion conflicted but no existing matching record could be read: hold, do not claim duplicate.
      return { kind: "hold", record };
    }
    return dispositionForExisting(raced);
  }
  return { kind: "start", record };
}

export function processedEventToWorkflowParams(record: ProcessedEventRecord): {
  rawBody: string;
  event: WorkflowEventContract;
} {
  const event: WorkflowEventContract = {
    event_id: record.workflow_id,
    idempotency_key: record.idempotency_key,
    source: record.source,
    workspace_id: record.workspace_id,
    form_id: record.form_id,
    revision: record.revision,
    payload: JSON.parse(record.payload_json) as unknown,
    received_at: record.received_at,
  };
  return {
    rawBody: JSON.stringify(event),
    event,
  };
}

export function newReceiptId(): string {
  return randomId("rcpt");
}
