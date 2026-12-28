import { D1WorkflowStore, type D1DatabaseLike } from "./adapters/d1Store.js";
import { FormalooHttpClient } from "./adapters/formalooHttp.js";
import {
  hashApprovalToken,
  verifyApprovalToken,
} from "./core/approvals.js";
import { approvalApplicationObserved } from "./core/approvalDelivery.js";
import {
  isWorkflowStartConfirmed,
  processedEventToWorkflowParams,
  recordInboundEvent,
  type ApprovalEventPayload,
} from "./core/intakeWorkflow.js";
import { APPROVAL_EVENT_TYPE } from "./core/workflowContract.js";
import { PROCESSED_EVENT_ACCEPTED_LEGACY } from "./core/types.js";
import {
  FORMALOO_TOKEN_HEADER,
  parseFormalooWebhookPayload,
  verifyFormalooWebhookToken,
} from "./core/formalooWebhook.js";
import { parseJsonBody, validateAndNormalizeIntake } from "./core/intake.js";
import { reconcileD1AgainstFormaloo } from "./core/reconcile.js";
import {
  SIGNATURE_HEADER,
  TIMESTAMP_HEADER,
  verifyWebhookSignature,
} from "./core/signature.js";
import type { FormalooClient, WorkflowStore } from "./core/types.js";

export interface Env {
  DB: D1DatabaseLike;
  INTAKE_WORKFLOW: WorkflowBindingLike;
  WEBHOOK_HMAC_SECRET: string;
  FORMALOO_WEBHOOK_SECRET: string;
  APPROVAL_HMAC_SECRET: string;
  FORMALOO_API_KEY: string;
  FORMALOO_API_TOKEN: string;
  FORMALOO_API_BASE?: string;
  FORMALOO_WORKSPACE_ID: string;
  FORMALOO_FORM_ID: string;
  SIGNATURE_MAX_SKEW_SECONDS?: string;
  ADMIN_BEARER_TOKEN?: string;
  CF_ACCESS_ALLOWED_EMAILS?: string;
  PROPOSAL_WORKFLOW?: WorkflowBindingLike;
  ONBOARDING_WORKFLOW?: WorkflowBindingLike;
  CARE_WORKFLOW?: WorkflowBindingLike;
}

export interface WorkflowBindingLike {
  create(options: {
    id: string;
    params: IntakeWorkflowParams | Record<string, unknown>;
  }): Promise<{ id: string }>;
  get(id: string): Promise<{
    sendEvent(event: { type: string; payload: ApprovalEventPayload }): Promise<void>;
  }>;
}

export interface IntakeWorkflowParams {
  rawBody: string;
  event: {
    event_id: string;
    idempotency_key: string;
    source: string;
    workspace_id: string;
    form_id: string;
    revision: number;
    payload: unknown;
    received_at: string;
  };
}

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

function emptyOk(statusHeader: string): Response {
  return new Response(null, {
    status: 200,
    headers: { "x-ldw-intake-status": statusHeader },
  });
}

export function createStore(env: Env): WorkflowStore {
  return new D1WorkflowStore(env.DB);
}

export function createFormalooClient(env: Env): FormalooClient {
  return new FormalooHttpClient({
    baseUrl: env.FORMALOO_API_BASE ?? "https://api.formaloo.me",
    apiKey: env.FORMALOO_API_KEY,
    apiToken: env.FORMALOO_API_TOKEN,
    workspaceId: env.FORMALOO_WORKSPACE_ID,
  });
}

export async function handleWebhook(
  request: Request,
  env: Env,
  store: WorkflowStore = createStore(env),
  formaloo: FormalooClient = createFormalooClient(env),
): Promise<Response> {
  const rawBody = await request.text();
  const parsedBody = parseJsonBody(rawBody);
  const formalooPayload = parseFormalooWebhookPayload(parsedBody);
  const receivedAt = new Date().toISOString();

  if (formalooPayload) {
    const token = await verifyFormalooWebhookToken(
      request.headers.get(FORMALOO_TOKEN_HEADER),
      env.FORMALOO_WEBHOOK_SECRET,
    );
    if (!token.ok) {
      return json({ error: "unauthorized", reason: token.reason }, 401);
    }

    try {
      const live = await formaloo.getRecord({
        formId: env.FORMALOO_FORM_ID,
        recordId: formalooPayload.slug,
      });
      if (live === null) {
        return json({ error: "readback_required" }, 500);
      }
    } catch {
      return json({ error: "readback_required" }, 500);
    }
  } else {
    const skew = env.SIGNATURE_MAX_SKEW_SECONDS
      ? Number.parseInt(env.SIGNATURE_MAX_SKEW_SECONDS, 10)
      : undefined;
    const verified = await verifyWebhookSignature({
      rawBody,
      timestampHeader: request.headers.get(TIMESTAMP_HEADER),
      signatureHeader: request.headers.get(SIGNATURE_HEADER),
      secret: env.WEBHOOK_HMAC_SECRET,
      ...(skew !== undefined && Number.isFinite(skew)
        ? { windowSeconds: skew }
        : {}),
    });
    if (!verified.ok) {
      return json({ error: "unauthorized", reason: verified.reason }, 401);
    }
  }

  const validation = await validateAndNormalizeIntake(rawBody, receivedAt, {
    workspace_id: env.FORMALOO_WORKSPACE_ID,
    form_id: env.FORMALOO_FORM_ID,
    received_at: receivedAt,
  });
  if (!validation.ok) {
    if (formalooPayload) {
      return emptyOk("invalid-ignored");
    }
    return json({ error: "invalid_intake", reasons: validation.reasons }, 400);
  }

  const recorded = await recordInboundEvent(store, validation.event, rawBody);
  if (recorded.kind === "duplicate") {
    return emptyOk("duplicate-ignored");
  }
  if (recorded.kind === "hold") {
    return json({ error: "inbound_identity_unconfirmed" }, 500);
  }

  // A retry (start_pending or legacy accepted) reuses the originally stored payload and identity,
  // never the latest inbound body.
  const startParams =
    recorded.kind === "retry_start"
      ? processedEventToWorkflowParams(recorded.record)
      : { rawBody, event: validation.event };
  const started = await startIntakeWorkflow(env, store, {
    workflowId: recorded.record.workflow_id,
    dedupeKey: recorded.record.dedupe_key,
    rawBody: startParams.rawBody,
    event: startParams.event,
  });
  if (!started.ok) {
    return json({ error: "workflow_create_failed" }, 500);
  }
  if (recorded.kind === "retry_start" && started.alreadyExisted) {
    return emptyOk("accepted");
  }
  return emptyOk("accepted");
}

async function workflowInstanceExists(env: Env, workflowId: string): Promise<boolean> {
  try {
    const instance = await env.INTAKE_WORKFLOW.get(workflowId);
    return Boolean(instance);
  } catch {
    return false;
  }
}

async function startIntakeWorkflow(
  env: Env,
  store: WorkflowStore,
  input: {
    workflowId: string;
    dedupeKey: string;
    rawBody: string;
    event: IntakeWorkflowParams["event"];
  },
): Promise<{ ok: true; alreadyExisted: boolean } | { ok: false }> {
  try {
    await env.INTAKE_WORKFLOW.create({
      id: input.workflowId,
      params: {
        rawBody: input.rawBody,
        event: input.event,
      },
    });
    await store.updateProcessedEventStatus(input.dedupeKey, "started");
    return { ok: true, alreadyExisted: false };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (/already exists|duplicate/i.test(message)) {
      // Error text alone is not proof. Positively read the instance with this exact workflow id.
      if (await workflowInstanceExists(env, input.workflowId)) {
        await store.updateProcessedEventStatus(input.dedupeKey, "started");
        return { ok: true, alreadyExisted: true };
      }
      return { ok: false };
    }
    return { ok: false };
  }
}

export async function recoverPendingIntakeStarts(
  env: Env,
  store: WorkflowStore = createStore(env),
): Promise<number> {
  const pending = [
    ...(await store.listProcessedEventsByStatus("start_pending")),
    // Legacy accepted rows are reconciled, not assumed started.
    ...(await store.listProcessedEventsByStatus(PROCESSED_EVENT_ACCEPTED_LEGACY)),
  ];
  let recovered = 0;
  for (const record of pending) {
    if (isWorkflowStartConfirmed(record.status)) {
      continue;
    }
    if (record.status === PROCESSED_EVENT_ACCEPTED_LEGACY) {
      if (await workflowInstanceExists(env, record.workflow_id)) {
        await store.updateProcessedEventStatus(record.dedupe_key, "started");
        recovered += 1;
        continue;
      }
    }
    const params = processedEventToWorkflowParams(record);
    const started = await startIntakeWorkflow(env, store, {
      workflowId: record.workflow_id,
      dedupeKey: record.dedupe_key,
      rawBody: params.rawBody,
      event: params.event,
    });
    if (started.ok) {
      recovered += 1;
    }
  }
  return recovered;
}

export async function handleApproval(
  request: Request,
  env: Env,
  token: string,
  store: WorkflowStore = createStore(env),
): Promise<Response> {
  const verified = await verifyApprovalToken(env.APPROVAL_HMAC_SECRET, token);
  if (!verified.ok) {
    return json({ error: "unauthorized", reason: verified.reason }, 401);
  }

  const acceptedAt = new Date().toISOString();
  const tokenHash = await hashApprovalToken(token);
  const accepted = await store.acceptApprovalDecision({
    approvalId: verified.payload.approval_id,
    workflowId: verified.payload.workflow_id,
    decision: verified.payload.decision,
    tokenHash,
    acceptedAt,
  });
  switch (accepted) {
    case "missing":
      return json({ error: "approval_not_found" }, 404);
    case "already_applied":
    case "decision_conflict":
      return json({ error: "approval_already_used" }, 409);
    case "expired":
      return json({ error: "approval_expired" }, 410);
    case "token_mismatch":
    case "workflow_mismatch":
      return json({ error: "unauthorized", reason: accepted }, 401);
    case "accepted":
    case "retry_delivery":
      break;
    default: {
      const exhaustive: never = accepted;
      return json({ error: "approval_state_invalid", reason: exhaustive }, 500);
    }
  }

  const delivered = await deliverAcceptedApproval(env, store, {
    approvalId: verified.payload.approval_id,
    workflowId: verified.payload.workflow_id,
    decision: verified.payload.decision,
    deliveredAt: acceptedAt,
  });
  if (!delivered.ok) {
    return json({ error: "approval_delivery_failed" }, 503);
  }

  return json({
    ok: true,
    workflow_id: verified.payload.workflow_id,
    decision: verified.payload.decision,
  });
}

async function deliverAcceptedApproval(
  env: Env,
  store: WorkflowStore,
  input: {
    approvalId: string;
    workflowId: string;
    decision: "approved" | "rejected";
    deliveredAt: string;
  },
): Promise<{ ok: true } | { ok: false }> {
  const applicationObserved = async (): Promise<boolean> => {
    const approval = await store.getApprovalRequest(input.approvalId);
    // Correlate the stored approval id, workflow and decision before trusting the receipt.
    if (
      !approval ||
      approval.approval_id !== input.approvalId ||
      approval.workflow_id !== input.workflowId ||
      approval.decision !== input.decision
    ) {
      return false;
    }
    const receipt = await store.getReceiptByWorkflowId(input.workflowId);
    return approvalApplicationObserved({
      decision: input.decision,
      receiptStatus: receipt?.status ?? null,
    });
  };

  if (await applicationObserved()) {
    await store.markApprovalApplied(input.approvalId, input.deliveredAt);
    return { ok: true };
  }

  // Durable delivery ownership. Only an approval still in "accepted" may be sent,
  // and only by the single request that wins the accepted -> delivering transition.
  // dispatch_unknown, delivering, and delivered are never blindly resent: the
  // provider has no documented idempotent delivery, so they wait for a
  // positively correlated application receipt (checked above and by reconciliation).
  const claimed = await store.claimApprovalDelivery(input.approvalId);
  if (!claimed) {
    return { ok: false };
  }

  try {
    const run = await store.getWorkflowRun(input.workflowId);
    const binding =
      run?.workflow_kind === "proposal"
        ? env.PROPOSAL_WORKFLOW
        : run?.workflow_kind === "onboarding"
          ? env.ONBOARDING_WORKFLOW
          : run?.workflow_kind === "care"
            ? env.CARE_WORKFLOW
            : env.INTAKE_WORKFLOW;
    if (!binding) {
      throw new Error("workflow_binding_missing");
    }
    const instance = await binding.get(input.workflowId);
    await instance.sendEvent({
      type: APPROVAL_EVENT_TYPE,
      payload: {
        decision: input.decision,
        approval_id: input.approvalId,
      },
    });
  } catch {
    await store.markApprovalDispatchUnknown(input.approvalId);
    return { ok: false };
  }

  // Transport success is delivery, not application.
  await store.markApprovalDelivered(input.approvalId);
  if (await applicationObserved()) {
    await store.markApprovalApplied(input.approvalId, input.deliveredAt);
  }
  return { ok: true };
}

export async function reconcileApprovalApplications(
  store: WorkflowStore,
  appliedAt = new Date().toISOString(),
): Promise<number> {
  const pending = await store.listApprovalsAwaitingDelivery();
  let applied = 0;
  for (const approval of pending) {
    if (!approval.decision) {
      continue;
    }
    const receipt = await store.getReceiptByWorkflowId(approval.workflow_id);
    if (
      approvalApplicationObserved({
        decision: approval.decision,
        receiptStatus: receipt?.status ?? null,
      })
    ) {
      await store.markApprovalApplied(approval.approval_id, appliedAt);
      applied += 1;
    }
  }
  return applied;
}

export async function handleHealth(
  env: Env,
  store: WorkflowStore = createStore(env),
): Promise<Response> {
  const schema = await store.getSchemaStatus();
  return json({
    ok: schema.ok,
    service: "ldw-durable-workflows",
    schema,
  });
}

export async function handleScheduled(
  env: Env,
  store: WorkflowStore = createStore(env),
  formaloo: FormalooClient = createFormalooClient(env),
): Promise<void> {
  await recoverPendingIntakeStarts(env, store);
  await reconcileApprovalApplications(store);
  await reconcileD1AgainstFormaloo(
    { store, formaloo },
    env.FORMALOO_FORM_ID,
  );
}
