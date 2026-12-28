import { runProofOfValueWorkflow } from "../client-ops/clientOpsWorkflow.js";
import {
  MemoryClientOpsArtifactStore,
  type ClientOpsArtifactRecord,
  type ClientOpsArtifactStore,
} from "../client-ops/artifactStore.js";
import type { WorkflowRuntime } from "../core/intakeWorkflow.js";
import { buildPovFromTelemetry } from "./povBridge.js";
import type { ClientHealthEvaluation, CompletedCareTaskLog } from "./types.js";

export interface PovHandoffResult {
  record: ClientOpsArtifactRecord;
  replay: boolean;
}

export async function runPovFromTelemetryWorkflow(
  deps: { artifacts?: ClientOpsArtifactStore },
  runtime: WorkflowRuntime,
  input: {
    run_id: string;
    evaluation: ClientHealthEvaluation;
    billing_period: string;
    care: CompletedCareTaskLog;
    auto_send?: boolean;
  },
): Promise<PovHandoffResult> {
  const built = buildPovFromTelemetry(
    input.evaluation,
    input.billing_period,
    input.care,
  );
  if (!built.ok) {
    return {
      record: {
        operation_ref: input.evaluation.target.operation_ref,
        kind: "pov_report",
        run_id: input.run_id,
        status: "validation_failed",
        markdown: "",
        html: "",
        ready_to_send: false,
        email_sent: false,
        message_sent: false,
        reasons: built.reasons,
        approval_event_type: "eddie-approval",
      },
      replay: false,
    };
  }

  return runProofOfValueWorkflow(
    { artifacts: deps.artifacts ?? new MemoryClientOpsArtifactStore() },
    runtime,
    {
      run_id: input.run_id,
      payload: built.value.input,
      ...(input.auto_send === true ? { auto_send: true } : {}),
    },
  );
}
