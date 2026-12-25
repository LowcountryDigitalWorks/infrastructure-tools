import type { WorkflowRuntime } from "./intakeWorkflow.js";
import {
  ensureApprovalWait,
  loadOrCreateRun,
  persistRun,
  recordStep,
  writeAudit,
  type OperatorWorkflowDeps,
} from "./operatorRuntime.js";
import { careIdempotencyKey } from "./workflowContract.js";
import type { WorkflowRunRecord } from "./types.js";

export interface CareSnapshotMetrics {
  uptime_ratio: number;
  incident_count: number;
  open_tickets: number;
  notes?: string;
}

export interface CareWorkflowInput {
  run_id: string;
  client_ref: string;
  period_id: string;
  service_ref: string;
  metrics: CareSnapshotMetrics;
}

export interface CareStatusSummary {
  client_ref: string;
  period_id: string;
  service_ref: string;
  status: "healthy" | "attention" | "critical";
  metrics: CareSnapshotMetrics;
  next_period_id: string;
}

export interface CareWorkflowResult {
  run: WorkflowRunRecord;
  replay: boolean;
}

export function nextCarePeriodId(periodId: string): string {
  const match = /^(\d{4})-(\d{2})$/.exec(periodId);
  if (!match) {
    return `${periodId}-next`;
  }
  const year = Number.parseInt(match[1] ?? "0", 10);
  const month = Number.parseInt(match[2] ?? "0", 10);
  if (month === 12) {
    return `${year + 1}-01`;
  }
  return `${year}-${String(month + 1).padStart(2, "0")}`;
}

export function buildCareStatusSummary(
  input: CareWorkflowInput,
): CareStatusSummary {
  const metrics: CareSnapshotMetrics = {
    uptime_ratio: input.metrics.uptime_ratio,
    incident_count: input.metrics.incident_count,
    open_tickets: input.metrics.open_tickets,
    ...(input.metrics.notes !== undefined ? { notes: input.metrics.notes } : {}),
  };
  let status: CareStatusSummary["status"] = "healthy";
  if (metrics.incident_count > 0 || metrics.open_tickets > 0 || metrics.uptime_ratio < 0.995) {
    status = "attention";
  }
  if (metrics.incident_count >= 3 || metrics.uptime_ratio < 0.98) {
    status = "critical";
  }
  return {
    client_ref: input.client_ref,
    period_id: input.period_id,
    service_ref: input.service_ref,
    status,
    metrics,
    next_period_id: nextCarePeriodId(input.period_id),
  };
}

function metricsValid(metrics: CareSnapshotMetrics): boolean {
  return (
    Number.isFinite(metrics.uptime_ratio) &&
    metrics.uptime_ratio >= 0 &&
    metrics.uptime_ratio <= 1 &&
    Number.isInteger(metrics.incident_count) &&
    metrics.incident_count >= 0 &&
    Number.isInteger(metrics.open_tickets) &&
    metrics.open_tickets >= 0
  );
}

export async function runCareWorkflow(
  deps: OperatorWorkflowDeps,
  runtime: WorkflowRuntime,
  input: CareWorkflowInput,
): Promise<CareWorkflowResult> {
  const idempotencyKey = careIdempotencyKey(input.client_ref, input.period_id);
  const loaded = await loadOrCreateRun(deps, {
    runId: input.run_id,
    kind: "care",
    idempotencyKey,
    opportunityRef: null,
    engagementRef: input.service_ref,
    payload: input,
  });
  if (loaded.replay) {
    return { run: loaded.run, replay: true };
  }

  const run = loaded.run;
  const payload = JSON.parse(run.payload_json) as CareWorkflowInput;
  if (!payload.client_ref || !payload.period_id || !metricsValid(payload.metrics)) {
    const failed = await persistRun(
      deps,
      run,
      "validation_failed",
      { reason: "invalid_care_snapshot" },
      true,
    );
    return { run: failed, replay: false };
  }

  const summary = buildCareStatusSummary(payload);
  await recordStep(deps, run.run_id, "ingest-snapshot", "completed", {
    period_id: payload.period_id,
  });
  await recordStep(deps, run.run_id, "build-status-summary", "completed", {
    status: summary.status,
    next_period_id: summary.next_period_id,
  });

  let approval;
  try {
    approval = await ensureApprovalWait(deps, runtime, run);
  } catch (error) {
    if (error instanceof Error && error.message === "waiting_for_approval") {
      const waiting = await persistRun(deps, run, "waiting", { summary }, false);
      return { run: waiting, replay: false };
    }
    const timedOut = await persistRun(
      deps,
      run,
      "held",
      { reason: "approval_timeout", client_delivery_sent: false, summary },
      true,
    );
    return { run: timedOut, replay: false };
  }

  if (approval.decision === "rejected") {
    const rejected = await persistRun(
      deps,
      run,
      "rejected",
      {
        decision: "rejected",
        client_delivery_sent: false,
        summary,
      },
      true,
    );
    await writeAudit(deps, run.run_id, "care_delivery_rejected", {
      approval_id: approval.approval_id,
    });
    return { run: rejected, replay: false };
  }

  const completed = await persistRun(
    deps,
    run,
    "completed",
    {
      decision: "approved",
      client_delivery_authorized: true,
      client_delivery_sent: false,
      summary,
      next_cycle_cursor: summary.next_period_id,
    },
    true,
  );
  await recordStep(deps, run.run_id, "record-completion", "completed", {
    next_cycle_cursor: summary.next_period_id,
    client_delivery_sent: false,
  });
  await writeAudit(deps, run.run_id, "care_cycle_completed", {
    approval_id: approval.approval_id,
    next_cycle_cursor: summary.next_period_id,
    client_delivery_sent: false,
  });
  return { run: completed, replay: false };
}
