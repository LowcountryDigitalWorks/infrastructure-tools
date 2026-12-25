import {
  createApprovalTokenPair,
  hashApprovalToken,
} from "./approvals.js";
import { randomId } from "./crypto.js";
import type { ApprovalEventPayload, WorkflowRuntime } from "./intakeWorkflow.js";
import type {
  AuditEventRecord,
  DeadLetterRecord,
  WorkflowKind,
  WorkflowRunRecord,
  WorkflowRunStatus,
  WorkflowStore,
} from "./types.js";

export interface OperatorWorkflowDeps {
  store: WorkflowStore;
  approvalSecret: string;
  nowIso?: () => string;
  nowSeconds?: () => number;
  actor?: string;
  onApprovalTokens?: (tokens: {
    workflow_id: string;
    approve_token: string;
    reject_token: string;
  }) => void;
}

export function operatorNowIso(deps: OperatorWorkflowDeps): string {
  return deps.nowIso?.() ?? new Date().toISOString();
}

export async function writeAudit(
  deps: OperatorWorkflowDeps,
  runId: string | null,
  action: string,
  detail: Record<string, unknown>,
): Promise<void> {
  const event: AuditEventRecord = {
    audit_id: randomId("aud"),
    run_id: runId,
    actor: deps.actor ?? "durable-workflows",
    action,
    detail_json: JSON.stringify(detail),
    created_at: operatorNowIso(deps),
  };
  await deps.store.insertAuditEvent(event);
}

export async function recordStep(
  deps: OperatorWorkflowDeps,
  runId: string,
  stepName: string,
  status: string,
  detail: Record<string, unknown> | null = null,
): Promise<void> {
  await deps.store.insertWorkflowStep({
    step_id: `stp_${runId}_${stepName}`,
    run_id: runId,
    step_name: stepName,
    status,
    detail_json: detail ? JSON.stringify(detail) : null,
    created_at: operatorNowIso(deps),
  });
}

export async function persistRun(
  deps: OperatorWorkflowDeps,
  run: WorkflowRunRecord,
  status: WorkflowRunStatus,
  result: Record<string, unknown> | null,
  completed: boolean,
): Promise<WorkflowRunRecord> {
  const now = operatorNowIso(deps);
  const next: WorkflowRunRecord = {
    ...run,
    status,
    result_json: result ? JSON.stringify(result) : run.result_json,
    updated_at: now,
    completed_at: completed ? now : run.completed_at,
  };
  await deps.store.upsertWorkflowRun(next);
  return next;
}

export async function deadLetterRun(
  deps: OperatorWorkflowDeps,
  run: WorkflowRunRecord,
  reason: string,
): Promise<DeadLetterRecord> {
  const existing = (await deps.store.listDeadLetters()).find(
    (item) => item.run_id === run.run_id && item.status === "open",
  );
  if (existing) {
    return existing;
  }
  const letter: DeadLetterRecord = {
    dead_letter_id: randomId("dlq"),
    run_id: run.run_id,
    workflow_kind: run.workflow_kind,
    reason,
    payload_json: run.payload_json,
    status: "open",
    created_at: operatorNowIso(deps),
    replayed_at: null,
  };
  await deps.store.insertDeadLetter(letter);
  await persistRun(deps, run, "dead_lettered", { reason }, true);
  await writeAudit(deps, run.run_id, "dead_lettered", { reason });
  return letter;
}

export async function ensureApprovalWait(
  deps: OperatorWorkflowDeps,
  runtime: WorkflowRuntime,
  run: WorkflowRunRecord,
): Promise<ApprovalEventPayload> {
  const existing = await deps.store.getApprovalRequestByWorkflowId(run.run_id);
  if (existing?.status === "consumed" && existing.decision) {
    return { decision: existing.decision, approval_id: existing.approval_id };
  }

  if (!existing) {
    const pair = await createApprovalTokenPair({
      secret: deps.approvalSecret,
      workflowId: run.run_id,
      nowSeconds: deps.nowSeconds?.() ?? Math.floor(Date.now() / 1000),
    });
    await deps.store.insertApprovalRequest({
      approval_id: pair.approval_id,
      workflow_id: run.run_id,
      event_id: run.run_id,
      approve_token_hash: await hashApprovalToken(pair.approve_token),
      reject_token_hash: await hashApprovalToken(pair.reject_token),
      status: "pending",
      expires_at: pair.expires_at,
      consumed_at: null,
      decision: null,
      created_at: operatorNowIso(deps),
    });
    deps.onApprovalTokens?.({
      workflow_id: run.run_id,
      approve_token: pair.approve_token,
      reject_token: pair.reject_token,
    });
  }

  await persistRun(deps, run, "waiting", null, false);
  await recordStep(deps, run.run_id, "wait-eddie-approval", "waiting", {
    event_type: "eddie-approval",
  });
  return runtime.waitForApproval("eddie-approval", "30 days");
}

export function isTerminalStatus(status: WorkflowRunStatus): boolean {
  switch (status) {
    case "completed":
    case "rejected":
    case "validation_failed":
      return true;
    case "queued":
    case "running":
    case "waiting":
    case "held":
    case "dead_lettered":
      return false;
    default: {
      const exhaustive: never = status;
      return exhaustive;
    }
  }
}

export async function loadOrCreateRun(
  deps: OperatorWorkflowDeps,
  input: {
    runId: string;
    kind: WorkflowKind;
    idempotencyKey: string;
    opportunityRef: string | null;
    engagementRef: string | null;
    payload: unknown;
  },
): Promise<{ run: WorkflowRunRecord; replay: boolean }> {
  const byKey = await deps.store.getWorkflowRunByIdempotencyKey(
    input.idempotencyKey,
  );
  if (byKey) {
    return { run: byKey, replay: isTerminalStatus(byKey.status) };
  }
  const existing = await deps.store.getWorkflowRun(input.runId);
  if (existing) {
    return { run: existing, replay: isTerminalStatus(existing.status) };
  }
  const now = operatorNowIso(deps);
  const run: WorkflowRunRecord = {
    run_id: input.runId,
    workflow_kind: input.kind,
    status: "running",
    idempotency_key: input.idempotencyKey,
    opportunity_ref: input.opportunityRef,
    engagement_ref: input.engagementRef,
    payload_json: JSON.stringify(input.payload),
    result_json: null,
    created_at: now,
    updated_at: now,
    completed_at: null,
  };
  await deps.store.upsertWorkflowRun(run);
  await writeAudit(deps, run.run_id, "run_started", {
    workflow_kind: input.kind,
    idempotency_key: input.idempotencyKey,
  });
  return { run, replay: false };
}
