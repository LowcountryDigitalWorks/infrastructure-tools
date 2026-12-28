import type { WorkflowRuntime } from "../core/intakeWorkflow.js";
import { APPROVAL_EVENT_TYPE } from "../core/workflowContract.js";
import {
  MemoryProposalOpsArtifactStore,
  type ProposalOpsArtifactRecord,
  type ProposalOpsArtifactStore,
} from "./artifactStore.js";
import { generateProposalSowPacket } from "./proposalSowGenerator.js";

export interface ProposalOpsWorkflowDeps {
  artifacts?: ProposalOpsArtifactStore;
}

export interface ProposalOpsWorkflowResult {
  record: ProposalOpsArtifactRecord;
  replay: boolean;
}

function emptyRecord(
  runId: string,
  operationRef: string,
  status: ProposalOpsArtifactRecord["status"],
  reasons: string[],
): ProposalOpsArtifactRecord {
  return {
    operation_ref: operationRef,
    kind: "proposal_sow_packet",
    run_id: runId,
    status,
    proposal_markdown: "",
    sow_markdown: "",
    html: "",
    ready_to_send: false,
    email_sent: false,
    message_sent: false,
    reasons,
    approval_event_type: APPROVAL_EVENT_TYPE,
  };
}

function isTerminal(status: ProposalOpsArtifactRecord["status"]): boolean {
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

function operationRefFromPayload(payload: unknown): string {
  if (
    typeof payload === "object" &&
    payload !== null &&
    "operation_ref" in payload &&
    typeof payload.operation_ref === "string"
  ) {
    return payload.operation_ref;
  }
  if (
    typeof payload === "object" &&
    payload !== null &&
    "data" in payload &&
    typeof payload.data === "object" &&
    payload.data !== null &&
    "Shq0yQ48" in payload.data &&
    typeof payload.data.Shq0yQ48 === "string"
  ) {
    return payload.data.Shq0yQ48;
  }
  return "invalid";
}

export async function runProposalOpsWorkflow(
  deps: ProposalOpsWorkflowDeps,
  runtime: WorkflowRuntime,
  input: {
    run_id: string;
    payload: unknown;
    auto_send?: boolean;
  },
): Promise<ProposalOpsWorkflowResult> {
  const store = deps.artifacts ?? new MemoryProposalOpsArtifactStore();

  if (input.auto_send === true) {
    return {
      record: emptyRecord(input.run_id, "blocked", "validation_failed", [
        "auto_send_forbidden",
      ]),
      replay: false,
    };
  }

  const generated = await runtime.doStep("intake", async () =>
    generateProposalSowPacket(input.payload),
  );
  if (!generated.ok) {
    return {
      record: emptyRecord(
        input.run_id,
        operationRefFromPayload(input.payload),
        "validation_failed",
        generated.reasons,
      ),
      replay: false,
    };
  }

  const packet = await runtime.doStep("generate-packet", async () => generated.value);

  const existing = await store.get(packet.input.operation_ref);
  if (existing && isTerminal(existing.status)) {
    return { record: existing, replay: true };
  }

  const draft: ProposalOpsArtifactRecord = {
    operation_ref: packet.input.operation_ref,
    kind: "proposal_sow_packet",
    run_id: existing?.run_id ?? input.run_id,
    status: "waiting",
    proposal_markdown: packet.proposal_markdown,
    sow_markdown: packet.sow_markdown,
    html: packet.html,
    ready_to_send: false,
    email_sent: false,
    message_sent: false,
    reasons: [],
    approval_event_type: APPROVAL_EVENT_TYPE,
    payment_rail: packet.pricing.payment_rail,
    price_label: packet.pricing.price_label,
  };
  await store.put(draft);

  let approval;
  try {
    approval = await runtime.waitForApproval(APPROVAL_EVENT_TYPE, "30 days");
  } catch (error) {
    if (error instanceof Error && error.message === "waiting_for_approval") {
      return { record: draft, replay: false };
    }
    const held: ProposalOpsArtifactRecord = {
      ...draft,
      status: "held",
      ready_to_send: false,
      reasons: ["approval_timeout"],
    };
    await store.put(held);
    return { record: held, replay: false };
  }

  if (approval.decision === "rejected") {
    const rejected: ProposalOpsArtifactRecord = {
      ...draft,
      status: "rejected",
      ready_to_send: false,
    };
    await store.put(rejected);
    return { record: rejected, replay: false };
  }

  const ready: ProposalOpsArtifactRecord = {
    ...draft,
    status: "ready_to_send",
    ready_to_send: true,
    email_sent: false,
    message_sent: false,
  };
  await store.put(ready);
  return { record: ready, replay: false };
}
