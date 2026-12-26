import { D1WorkflowStore, type D1DatabaseLike } from "./adapters/d1Store.js";
import { FormalooHttpClient } from "./adapters/formalooHttp.js";
import {
  hashApprovalToken,
  verifyApprovalToken,
} from "./core/approvals.js";
import {
  recordInboundEvent,
  type ApprovalEventPayload,
} from "./core/intakeWorkflow.js";
import { APPROVAL_EVENT_TYPE } from "./core/workflowContract.js";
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
  BILLING_WORKFLOW?: WorkflowBindingLike;
  STRIPE_WEBHOOK_SECRET?: string;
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

  const dedupe = await recordInboundEvent(store, validation.event, rawBody);
  if (dedupe === "duplicate") {
    return emptyOk("duplicate-ignored");
  }

  try {
    await env.INTAKE_WORKFLOW.create({
      id: validation.event.event_id,
      params: {
        rawBody,
        event: validation.event,
      },
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (/already exists|duplicate/i.test(message)) {
      return emptyOk("duplicate-ignored");
    }
    return json({ error: "workflow_create_failed" }, 500);
  }

  return emptyOk("accepted");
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

  const consumedAt = new Date().toISOString();
  const consumed = await store.consumeApprovalRequest(
    verified.payload.approval_id,
    verified.payload.decision,
    consumedAt,
  );
  if (consumed === "missing") {
    return json({ error: "approval_not_found" }, 404);
  }
  if (consumed === "already_consumed") {
    return json({ error: "approval_already_used" }, 409);
  }
  if (consumed === "expired") {
    return json({ error: "approval_expired" }, 410);
  }

  const stored = await store.getApprovalRequest(verified.payload.approval_id);
  if (!stored) {
    return json({ error: "approval_not_found" }, 404);
  }
  const tokenHash = await hashApprovalToken(token);
  if (
    tokenHash !== stored.approve_token_hash &&
    tokenHash !== stored.reject_token_hash
  ) {
    return json({ error: "unauthorized", reason: "token_mismatch" }, 401);
  }

  const run = await store.getWorkflowRun(verified.payload.workflow_id);
  const binding =
    run?.workflow_kind === "proposal"
      ? env.PROPOSAL_WORKFLOW
      : run?.workflow_kind === "onboarding"
        ? env.ONBOARDING_WORKFLOW
        : run?.workflow_kind === "care"
          ? env.CARE_WORKFLOW
          : run?.workflow_kind === "billing"
            ? env.BILLING_WORKFLOW
            : env.INTAKE_WORKFLOW;
  if (!binding) {
    return json({ error: "workflow_binding_missing" }, 500);
  }
  const instance = await binding.get(verified.payload.workflow_id);
  await instance.sendEvent({
    type: APPROVAL_EVENT_TYPE,
    payload: {
      decision: verified.payload.decision,
      approval_id: verified.payload.approval_id,
    },
  });

  return json({
    ok: true,
    workflow_id: verified.payload.workflow_id,
    decision: verified.payload.decision,
  });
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
  await reconcileD1AgainstFormaloo(
    { store, formaloo },
    env.FORMALOO_FORM_ID,
  );
}
