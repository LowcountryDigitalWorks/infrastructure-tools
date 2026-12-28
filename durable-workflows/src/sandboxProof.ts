import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MemoryFormalooClient } from "./adapters/memoryFormaloo.js";
import { openSqliteStore } from "./adapters/sqliteStore.js";
import {
  applyCommercialTransition,
  commercialScopeKey,
  ensureCommercialLead,
} from "./core/commercialWorkflow.js";
import { replayDeadLetter } from "./core/deadLetterReplay.js";
import { mapFormalooWebhookToEvent } from "./core/intake.js";
import { deriveOperationKey } from "./core/operationKey.js";
import { buildOperatorSnapshot } from "./core/operatorInspect.js";
import { runProposalWorkflow } from "./core/proposalWorkflow.js";
import { APPROVAL_EVENT_TYPE } from "./core/workflowContract.js";
import { startLocalServer, type LocalServerHandle } from "./localServer.js";
import {
  SANDBOX_FORM_ID,
  SANDBOX_OPERATION_FIELD,
  SANDBOX_OPERATION_REF,
  SANDBOX_RECEIVED_AT,
  SANDBOX_REPLAY_ROW_SLUG,
  SANDBOX_ROW_SLUG,
  SANDBOX_WORKSPACE_ID,
  formalooLabSandboxFormSubmit,
  formalooLabSandboxReplaySubmit,
  formalooLabSandboxSameOperationRefNewRow,
  formalooLabSandboxSeedFields,
} from "./sandboxLabFixtures.js";

export const SANDBOX_PROOF_WEBHOOK_SECRET = "sandbox-formaloo-webhook";
export const SANDBOX_PROOF_APPROVAL_SECRET = "sandbox-approval-hmac";
export const SANDBOX_PROOF_ADMIN_TOKEN = "sandbox-admin-local";

const LIVE_CREDENTIAL_ENV = [
  "CLOUDFLARE_API_TOKEN",
  "CF_API_TOKEN",
  "FORMALOO_API_KEY",
  "FORMALOO_API_TOKEN",
] as const;

export interface SandboxProofStep {
  name: string;
  ok: boolean;
  detail: string;
}

export interface SandboxProofResult {
  ok: boolean;
  workspace_id: string;
  form_id: string;
  operation_field: string;
  wait_event: string;
  steps: SandboxProofStep[];
  intake_receipt_path: string;
  audit_export_path: string;
  proof_receipt_path: string;
  work_dir: string;
}

export interface SandboxProofOptions {
  workDir?: string;
}

function failClosedIfLiveCredentialsPresent(): void {
  const present = LIVE_CREDENTIAL_ENV.filter((name) => {
    const value = process.env[name];
    return typeof value === "string" && value.trim() !== "";
  });
  if (present.length > 0) {
    throw new Error(
      `sandbox proof is offline-only; unset ${present.join(", ")}`,
    );
  }
}

async function waitFor<T>(
  fn: () => Promise<T | null | undefined> | T | null | undefined,
  timeoutMs = 4000,
): Promise<T> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const value = await fn();
    if (value) {
      return value;
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error("sandbox_proof_timeout");
}

function formalooWebhookRequest(url: string, body: unknown): Request {
  return new Request(url, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-formaloo-token": SANDBOX_PROOF_WEBHOOK_SECRET,
    },
    body: JSON.stringify(body),
  });
}

function recordStep(
  steps: SandboxProofStep[],
  name: string,
  ok: boolean,
  detail: string,
): void {
  steps.push({ name, ok, detail });
  if (!ok) {
    throw new Error(`${name}: ${detail}`);
  }
}

async function workflowIdForWebhook(
  body: Record<string, unknown>,
): Promise<string> {
  const mapped = await mapFormalooWebhookToEvent(body, {
    workspace_id: SANDBOX_WORKSPACE_ID,
    form_id: SANDBOX_FORM_ID,
    received_at: SANDBOX_RECEIVED_AT,
  });
  if (!mapped) {
    throw new Error("sandbox fixture did not map to a workflow event");
  }
  return mapped.event_id;
}

async function approveIntake(
  server: LocalServerHandle,
  workflowId: string,
): Promise<void> {
  const tokens = await waitFor(() => server.engine.getIssuedApprovals(workflowId));
  const approved = await fetch(
    `${server.url}/approvals/${encodeURIComponent(tokens.approve_token)}`,
    { method: "POST" },
  );
  if (approved.status !== 200) {
    throw new Error(`approval_http_${approved.status}`);
  }
}

export async function runSandboxProof(
  options: SandboxProofOptions = {},
): Promise<SandboxProofResult> {
  failClosedIfLiveCredentialsPresent();

  const workDir =
    options.workDir ?? mkdtempSync(join(tmpdir(), "ldw-sandbox-proof-"));
  mkdirSync(workDir, { recursive: true });
  const sqlitePath = join(workDir, "sandbox.sqlite");
  const intakeReceiptPath = join(workDir, "intake-receipt.json");
  const auditExportPath = join(workDir, "audit-export.json");
  const proofReceiptPath = join(workDir, "sandbox-proof-receipt.json");
  for (const path of [sqlitePath, `${sqlitePath}-wal`, `${sqlitePath}-shm`]) {
    rmSync(path, { force: true });
  }

  const store = openSqliteStore(sqlitePath);
  const formaloo = new MemoryFormalooClient();
  const seedFields = formalooLabSandboxSeedFields();
  formaloo.records.set(SANDBOX_ROW_SLUG, {
    id: SANDBOX_ROW_SLUG,
    form_id: SANDBOX_FORM_ID,
    fields: { ...seedFields },
  });
  formaloo.records.set(SANDBOX_REPLAY_ROW_SLUG, {
    id: SANDBOX_REPLAY_ROW_SLUG,
    form_id: SANDBOX_FORM_ID,
    fields: { ...seedFields },
  });

  const steps: SandboxProofStep[] = [];
  const server = await startLocalServer({
    host: "127.0.0.1",
    port: 0,
    store,
    formaloo,
    sqlitePath,
    env: {
      WEBHOOK_HMAC_SECRET: "sandbox-webhook-hmac",
      FORMALOO_WEBHOOK_SECRET: SANDBOX_PROOF_WEBHOOK_SECRET,
      APPROVAL_HMAC_SECRET: SANDBOX_PROOF_APPROVAL_SECRET,
      ADMIN_BEARER_TOKEN: SANDBOX_PROOF_ADMIN_TOKEN,
      FORMALOO_WORKSPACE_ID: SANDBOX_WORKSPACE_ID,
      FORMALOO_FORM_ID: SANDBOX_FORM_ID,
    },
  });

  try {
    const health = await fetch(`${server.url}/healthz`);
    const healthBody = (await health.json()) as { ok?: boolean };
    recordStep(
      steps,
      "healthz",
      health.status === 200 && healthBody.ok === true,
      `status=${health.status}`,
    );

    const submit = formalooLabSandboxFormSubmit();
    const workflowId = await workflowIdForWebhook(submit);
    const accepted = await fetch(
      formalooWebhookRequest(`${server.url}/webhooks/formaloo`, submit),
    );
    recordStep(
      steps,
      "ingest_formaloo_lab_submit",
      accepted.status === 200 &&
        (await accepted.text()) === "" &&
        accepted.headers.get("x-ldw-intake-status") === "accepted",
      `workflow_id=${workflowId}`,
    );

    const replay = await fetch(
      formalooWebhookRequest(
        `${server.url}/webhooks/formaloo`,
        formalooLabSandboxReplaySubmit(),
      ),
    );
    recordStep(
      steps,
      "idempotent_webhook_replay",
      replay.status === 200 &&
        replay.headers.get("x-ldw-intake-status") === "duplicate-ignored",
      "duplicate-ignored",
    );

    const awaiting = await waitFor(() =>
      store.getReceiptByWorkflowId(workflowId).then((row) =>
        row && row.status === "AWAITING_APPROVAL" ? row : null,
      ),
    );
    const approval = await store.getApprovalRequestByWorkflowId(workflowId);
    recordStep(
      steps,
      "pause_on_eddie_approval",
      awaiting.status === "AWAITING_APPROVAL" &&
        approval?.status === "pending" &&
        APPROVAL_EVENT_TYPE === "eddie-approval",
      `receipt=${awaiting.status}; approval=${approval?.status ?? "missing"}; wait_event=${APPROVAL_EVENT_TYPE}`,
    );

    await approveIntake(server, workflowId);
    const completed = await waitFor(() =>
      store.getReceiptByWorkflowId(workflowId).then((row) =>
        row && row.status === "COMPLETED" ? row : null,
      ),
    );
    const operationKey = await deriveOperationKey({
      workspace: SANDBOX_WORKSPACE_ID,
      form: SANDBOX_FORM_ID,
      operationKind: "create",
      logicalIdentity: SANDBOX_OPERATION_REF,
    });
    const dispatch = await store.getDispatch(operationKey);
    recordStep(
      steps,
      "resume_on_eddie_approval",
      completed.status === "COMPLETED" &&
        completed.readback_verified === true &&
        dispatch?.status === "VERIFIED" &&
        formaloo.createCalls === 1,
      `receipt=${completed.status}; dispatch=${dispatch?.status ?? "missing"}`,
    );

    writeFileSync(
      intakeReceiptPath,
      `${JSON.stringify(completed, null, 2)}\n`,
      "utf8",
    );

    const secondSubmit = formalooLabSandboxSameOperationRefNewRow();
    const secondWorkflowId = await workflowIdForWebhook(secondSubmit);
    const secondAccepted = await fetch(
      formalooWebhookRequest(`${server.url}/webhooks/formaloo`, secondSubmit),
    );
    recordStep(
      steps,
      "ingest_same_operation_ref_new_row",
      secondAccepted.status === 200 &&
        secondAccepted.headers.get("x-ldw-intake-status") === "accepted",
      `workflow_id=${secondWorkflowId}`,
    );
    await waitFor(() =>
      store.getReceiptByWorkflowId(secondWorkflowId).then((row) =>
        row && row.status === "AWAITING_APPROVAL" ? row : null,
      ),
    );
    await approveIntake(server, secondWorkflowId);
    const secondReceipt = await waitFor(() =>
      store.getReceiptByWorkflowId(secondWorkflowId).then((row) =>
        row && (row.status === "COMPLETED" || row.status === "HELD")
          ? row
          : null,
      ),
    );
    recordStep(
      steps,
      "operation_ref_dispatch_dedupe",
      secondReceipt.status === "COMPLETED" &&
        secondReceipt.readback_verified === true &&
        formaloo.createCalls === 1,
      `createCalls=${formaloo.createCalls}; second=${secondReceipt.status}`,
    );

    const scope = commercialScopeKey(SANDBOX_WORKSPACE_ID, SANDBOX_FORM_ID);
    await ensureCommercialLead(store, SANDBOX_WORKSPACE_ID, SANDBOX_FORM_ID);
    const proposalBody = {
      run_id: "run_sandbox_proposal_dlq",
      opportunity_ref: scope,
      engagement_ref: "eng_sandbox_dlq",
      source_revision: "src_sandbox_dlq",
      draft_ref: "draft_sandbox_001",
      workspace_id: SANDBOX_WORKSPACE_ID,
      form_id: SANDBOX_FORM_ID,
      scope_summary: "Sandbox proposal for dead-letter replay.",
      requested_revision: 3,
    };
    const proposalStart = await fetch(`${server.url}/admin/workflows/proposal`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${SANDBOX_PROOF_ADMIN_TOKEN}`,
        "content-type": "application/json",
      },
      body: JSON.stringify(proposalBody),
    });
    const deadLettered = await waitFor(() =>
      store.getWorkflowRun(proposalBody.run_id).then((run) =>
        run && run.status === "dead_lettered" ? run : null,
      ),
    );
    const letters = await store.listDeadLetters();
    const openLetter = letters.find(
      (letter) => letter.run_id === proposalBody.run_id && letter.status === "open",
    );
    recordStep(
      steps,
      "dead_letter_capture",
      proposalStart.status === 200 &&
        deadLettered.status === "dead_lettered" &&
        openLetter !== undefined,
      `dead_letter_id=${openLetter?.dead_letter_id ?? "missing"}`,
    );

    if (!openLetter) {
      throw new Error("dead_letter_missing");
    }
    const dryRun = await replayDeadLetter(
      {
        store,
        approvalSecret: SANDBOX_PROOF_APPROVAL_SECRET,
        actor: "sandbox-proof",
      },
      openLetter.dead_letter_id,
      false,
    );
    await applyCommercialTransition(store, {
      workspaceId: SANDBOX_WORKSPACE_ID,
      formId: SANDBOX_FORM_ID,
      requestedStage: "QUALIFIED",
      requestedRevision: 2,
    });
    const replayed = await replayDeadLetter(
      {
        store,
        approvalSecret: SANDBOX_PROOF_APPROVAL_SECRET,
        actor: "sandbox-proof",
      },
      openLetter.dead_letter_id,
      true,
    );
    const waitingProposal = await store.getWorkflowRun(proposalBody.run_id);
    recordStep(
      steps,
      "dead_letter_replay",
      dryRun.dry_run === true &&
        replayed.action === "replay" &&
        waitingProposal?.status === "waiting",
      `replay=${replayed.action}; status=${waitingProposal?.status ?? "missing"}`,
    );

    const proposalApproval = await waitFor(() =>
      store.getApprovalRequestByWorkflowId(proposalBody.run_id),
    );
    const consumed = await store.consumeApprovalRequest(
      proposalApproval.approval_id,
      "approved",
      new Date().toISOString(),
    );
    if (consumed !== "consumed") {
      throw new Error(`proposal_approval_${consumed}`);
    }
    await runProposalWorkflow(
      {
        store,
        approvalSecret: SANDBOX_PROOF_APPROVAL_SECRET,
        actor: "sandbox-proof",
      },
      {
        async doStep(_name, fn) {
          return fn();
        },
        async waitForApproval() {
          const current = await store.getApprovalRequestByWorkflowId(
            proposalBody.run_id,
          );
          if (current?.status === "consumed" && current.decision) {
            return {
              decision: current.decision,
              approval_id: current.approval_id,
            };
          }
          throw new Error("waiting_for_approval");
        },
      },
      proposalBody,
    );
    const completedProposal = await store.getWorkflowRun(proposalBody.run_id);
    recordStep(
      steps,
      "proposal_resume_after_replay",
      completedProposal?.status === "completed",
      `status=${completedProposal?.status ?? "missing"}`,
    );

    const snapshot = await buildOperatorSnapshot(store);
    writeFileSync(
      auditExportPath,
      `${JSON.stringify(snapshot, null, 2)}\n`,
      "utf8",
    );
    recordStep(
      steps,
      "audit_export",
      snapshot.audit_events.length > 0 &&
        snapshot.dead_letters.some((letter) => letter.status === "replayed"),
      `audit_events=${snapshot.audit_events.length}; dead_letters=${snapshot.dead_letters.length}`,
    );

    const result: SandboxProofResult = {
      ok: steps.every((step) => step.ok),
      workspace_id: SANDBOX_WORKSPACE_ID,
      form_id: SANDBOX_FORM_ID,
      operation_field: SANDBOX_OPERATION_FIELD,
      wait_event: APPROVAL_EVENT_TYPE,
      steps,
      intake_receipt_path: intakeReceiptPath,
      audit_export_path: auditExportPath,
      proof_receipt_path: proofReceiptPath,
      work_dir: workDir,
    };
    writeFileSync(
      proofReceiptPath,
      `${JSON.stringify(result, null, 2)}\n`,
      "utf8",
    );
    return result;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (!steps.some((step) => !step.ok)) {
      steps.push({ name: "sandbox_proof", ok: false, detail: message });
    }
    const result: SandboxProofResult = {
      ok: false,
      workspace_id: SANDBOX_WORKSPACE_ID,
      form_id: SANDBOX_FORM_ID,
      operation_field: SANDBOX_OPERATION_FIELD,
      wait_event: APPROVAL_EVENT_TYPE,
      steps,
      intake_receipt_path: intakeReceiptPath,
      audit_export_path: auditExportPath,
      proof_receipt_path: proofReceiptPath,
      work_dir: workDir,
    };
    writeFileSync(
      proofReceiptPath,
      `${JSON.stringify(result, null, 2)}\n`,
      "utf8",
    );
    return result;
  } finally {
    await server.close();
  }
}

export function formatSandboxProofSummary(result: SandboxProofResult): string {
  const lines = [
    `LDW Durable Workflows sandbox proof: ${result.ok ? "PASS" : "FAIL"}`,
    `workspace=${result.workspace_id} form=${result.form_id} field=${result.operation_field} wait_event=${result.wait_event}`,
    ...result.steps.map(
      (step) => `${step.ok ? "PASS" : "FAIL"} ${step.name} — ${step.detail}`,
    ),
    `intake_receipt=${result.intake_receipt_path}`,
    `audit_export=${result.audit_export_path}`,
    `proof_receipt=${result.proof_receipt_path}`,
  ];
  return `${lines.join("\n")}\n`;
}
