import type { WorkflowRuntime } from "../core/intakeWorkflow.js";
import { APPROVAL_EVENT_TYPE } from "../core/workflowContract.js";
import {
  MemoryClientOpsArtifactStore,
  type ClientOpsArtifactRecord,
  type ClientOpsArtifactStore,
  type ClientOpsKind,
} from "./artifactStore.js";
import { generateOnboardingPacket } from "./onboardingPacketGenerator.js";
import { generateProofOfValueReport } from "./proofOfValueReportGenerator.js";

export interface ClientOpsWorkflowDeps {
  artifacts?: ClientOpsArtifactStore;
}

export interface ClientOpsWorkflowResult {
  record: ClientOpsArtifactRecord;
  replay: boolean;
}

function emptyRecord(
  kind: ClientOpsKind,
  runId: string,
  operationRef: string,
  status: ClientOpsArtifactRecord["status"],
  reasons: string[],
): ClientOpsArtifactRecord {
  return {
    operation_ref: operationRef,
    kind,
    run_id: runId,
    status,
    markdown: "",
    html: "",
    ready_to_send: false,
    email_sent: false,
    message_sent: false,
    reasons,
    approval_event_type: APPROVAL_EVENT_TYPE,
  };
}

function isTerminal(status: ClientOpsArtifactRecord["status"]): boolean {
  switch (status) {
    case "ready_to_send":
    case "rejected":
    case "validation_failed":
      return true;
    case "waiting":
    case "held":
      return false;
    default: {
      const exhaustive: never = status;
      return exhaustive;
    }
  }
}

async function generateForKind(
  kind: ClientOpsKind,
  payload: unknown,
): Promise<
  | { ok: true; operation_ref: string; markdown: string; html: string }
  | { ok: false; operation_ref: string; reasons: string[] }
> {
  switch (kind) {
    case "onboarding_packet": {
      const generated = generateOnboardingPacket(payload);
      if (!generated.ok) {
        const operationRef =
          typeof payload === "object" &&
          payload !== null &&
          "operation_ref" in payload &&
          typeof payload.operation_ref === "string"
            ? payload.operation_ref
            : "invalid";
        return { ok: false, operation_ref: operationRef, reasons: generated.reasons };
      }
      return {
        ok: true,
        operation_ref: generated.value.input.operation_ref,
        markdown: generated.value.markdown,
        html: generated.value.html,
      };
    }
    case "pov_report": {
      const generated = generateProofOfValueReport(payload);
      if (!generated.ok) {
        const operationRef =
          typeof payload === "object" &&
          payload !== null &&
          "operation_ref" in payload &&
          typeof payload.operation_ref === "string"
            ? payload.operation_ref
            : "invalid";
        return { ok: false, operation_ref: operationRef, reasons: generated.reasons };
      }
      return {
        ok: true,
        operation_ref: generated.value.input.operation_ref,
        markdown: generated.value.markdown,
        html: generated.value.html,
      };
    }
    default: {
      const exhaustive: never = kind;
      throw new Error(`unsupported_client_ops_kind:${exhaustive}`);
    }
  }
}

export async function runClientOpsWorkflow(
  deps: ClientOpsWorkflowDeps,
  runtime: WorkflowRuntime,
  input: {
    kind: ClientOpsKind;
    run_id: string;
    payload: unknown;
    auto_send?: boolean;
  },
): Promise<ClientOpsWorkflowResult> {
  const store = deps.artifacts ?? new MemoryClientOpsArtifactStore();

  if (input.auto_send === true) {
    const blocked = emptyRecord(
      input.kind,
      input.run_id,
      "blocked",
      "validation_failed",
      ["auto_send_forbidden"],
    );
    return { record: blocked, replay: false };
  }

  const generated = await generateForKind(input.kind, input.payload);
  if (!generated.ok) {
    const failed = emptyRecord(
      input.kind,
      input.run_id,
      generated.operation_ref,
      "validation_failed",
      generated.reasons,
    );
    return { record: failed, replay: false };
  }

  const existing = await store.get(generated.operation_ref, input.kind);
  if (existing && isTerminal(existing.status)) {
    return { record: existing, replay: true };
  }

  const draft: ClientOpsArtifactRecord = {
    operation_ref: generated.operation_ref,
    kind: input.kind,
    run_id: existing?.run_id ?? input.run_id,
    status: "waiting",
    markdown: generated.markdown,
    html: generated.html,
    ready_to_send: false,
    email_sent: false,
    message_sent: false,
    reasons: [],
    approval_event_type: APPROVAL_EVENT_TYPE,
  };
  await store.put(draft);

  let approval;
  try {
    approval = await runtime.waitForApproval(APPROVAL_EVENT_TYPE, "30 days");
  } catch (error) {
    if (error instanceof Error && error.message === "waiting_for_approval") {
      return { record: draft, replay: false };
    }
    const held: ClientOpsArtifactRecord = {
      ...draft,
      status: "held",
      ready_to_send: false,
      reasons: ["approval_timeout"],
    };
    await store.put(held);
    return { record: held, replay: false };
  }

  if (approval.decision === "rejected") {
    const rejected: ClientOpsArtifactRecord = {
      ...draft,
      status: "rejected",
      ready_to_send: false,
    };
    await store.put(rejected);
    return { record: rejected, replay: false };
  }

  const ready: ClientOpsArtifactRecord = {
    ...draft,
    status: "ready_to_send",
    ready_to_send: true,
    email_sent: false,
    message_sent: false,
  };
  await store.put(ready);
  return { record: ready, replay: false };
}

export async function runOnboardingPacketWorkflow(
  deps: ClientOpsWorkflowDeps,
  runtime: WorkflowRuntime,
  input: { run_id: string; payload: unknown; auto_send?: boolean },
): Promise<ClientOpsWorkflowResult> {
  return runClientOpsWorkflow(deps, runtime, {
    kind: "onboarding_packet",
    ...input,
  });
}

export async function runProofOfValueWorkflow(
  deps: ClientOpsWorkflowDeps,
  runtime: WorkflowRuntime,
  input: { run_id: string; payload: unknown; auto_send?: boolean },
): Promise<ClientOpsWorkflowResult> {
  return runClientOpsWorkflow(deps, runtime, {
    kind: "pov_report",
    ...input,
  });
}
