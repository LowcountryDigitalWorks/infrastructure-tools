import { applyCommercialTransition } from "./commercialWorkflow.js";
import type { WorkflowRuntime } from "./intakeWorkflow.js";
import {
  deadLetterRun,
  ensureApprovalWait,
  loadOrCreateRun,
  persistRun,
  recordStep,
  writeAudit,
  type OperatorWorkflowDeps,
} from "./operatorRuntime.js";
import { proposalIdempotencyKey } from "./workflowContract.js";
import type { WorkflowRunRecord } from "./types.js";

export interface ProposalWorkflowInput {
  run_id: string;
  opportunity_ref: string;
  engagement_ref: string;
  source_revision: string;
  draft_ref: string;
  workspace_id: string;
  form_id: string;
  scope_summary: string;
  requested_revision: number;
  auto_send_customer_email?: boolean;
  commit_pricing?: boolean;
}

export interface ProposalWorkflowResult {
  run: WorkflowRunRecord;
  replay: boolean;
}

function asInput(payloadJson: string): ProposalWorkflowInput {
  return JSON.parse(payloadJson) as ProposalWorkflowInput;
}

export async function runProposalWorkflow(
  deps: OperatorWorkflowDeps,
  runtime: WorkflowRuntime,
  input: ProposalWorkflowInput,
): Promise<ProposalWorkflowResult> {
  const idempotencyKey = proposalIdempotencyKey(
    input.engagement_ref,
    input.source_revision,
  );
  const loaded = await loadOrCreateRun(deps, {
    runId: input.run_id,
    kind: "proposal",
    idempotencyKey,
    opportunityRef: input.opportunity_ref,
    engagementRef: input.engagement_ref,
    payload: input,
  });
  if (loaded.replay) {
    return { run: loaded.run, replay: true };
  }

  const run = loaded.run;
  const payload = asInput(run.payload_json);

  if (payload.auto_send_customer_email) {
    await recordStep(deps, run.run_id, "guardrail-customer-email", "blocked", {
      customer_email_sent: false,
    });
    const failed = await persistRun(
      deps,
      run,
      "validation_failed",
      {
        reason: "customer_email_requires_human_approval",
        customer_email_sent: false,
        pricing_committed: false,
      },
      true,
    );
    await writeAudit(deps, run.run_id, "guardrail_blocked", {
      reason: "customer_email_requires_human_approval",
    });
    return { run: failed, replay: false };
  }

  if (!payload.draft_ref || !payload.source_revision || !payload.scope_summary) {
    const failed = await persistRun(
      deps,
      run,
      "validation_failed",
      { reason: "missing_scope_or_draft" },
      true,
    );
    return { run: failed, replay: false };
  }

  const commercial = await deps.store.getCommercialRecord(payload.opportunity_ref);
  if (!commercial || (commercial.stage !== "QUALIFIED" && commercial.stage !== "PROPOSED")) {
    await deadLetterRun(deps, run, "opportunity_not_qualified");
    const dead = await deps.store.getWorkflowRun(run.run_id);
    return { run: dead ?? run, replay: false };
  }

  await recordStep(deps, run.run_id, "validate-scope", "completed", {
    opportunity_ref: payload.opportunity_ref,
    draft_ref: payload.draft_ref,
    source_revision: payload.source_revision,
    pricing_committed: false,
    customer_email_sent: false,
  });

  let approval;
  try {
    approval = await ensureApprovalWait(deps, runtime, run);
  } catch (error) {
    if (error instanceof Error && error.message === "waiting_for_approval") {
      const waiting = await persistRun(deps, run, "waiting", null, false);
      return { run: waiting, replay: false };
    }
    const timedOut = await persistRun(
      deps,
      run,
      "held",
      { reason: "approval_timeout", pricing_committed: false },
      true,
    );
    await writeAudit(deps, run.run_id, "approval_timeout", {});
    return { run: timedOut, replay: false };
  }

  if (approval.decision === "rejected") {
    const rejected = await persistRun(
      deps,
      run,
      "rejected",
      {
        decision: "rejected",
        pricing_committed: false,
        customer_email_sent: false,
      },
      true,
    );
    await recordStep(deps, run.run_id, "record-decision", "rejected", {
      decision: "rejected",
    });
    await writeAudit(deps, run.run_id, "proposal_rejected", {
      approval_id: approval.approval_id,
    });
    return { run: rejected, replay: false };
  }

  if (commercial.stage === "QUALIFIED") {
    const transition = await applyCommercialTransition(deps.store, {
      workspaceId: payload.workspace_id,
      formId: payload.form_id,
      requestedStage: "PROPOSED",
      requestedRevision: payload.requested_revision,
      draftRef: payload.draft_ref,
      sourceRevision: payload.source_revision,
      scopeKey: payload.opportunity_ref,
    });
    if (transition.action === "hold") {
      await deadLetterRun(deps, run, `commercial_hold:${transition.reason}`);
      const dead = await deps.store.getWorkflowRun(run.run_id);
      return { run: dead ?? run, replay: false };
    }
  }

  const pricingCommitted = payload.commit_pricing === true;
  const completed = await persistRun(
    deps,
    run,
    "completed",
    {
      decision: "approved",
      pricing_committed: pricingCommitted,
      customer_email_sent: false,
      draft_ref: payload.draft_ref,
      source_revision: payload.source_revision,
      scope_summary: payload.scope_summary,
    },
    true,
  );
  await recordStep(deps, run.run_id, "record-decision", "approved", {
    decision: "approved",
    pricing_committed: pricingCommitted,
    customer_email_sent: false,
  });
  await writeAudit(deps, run.run_id, "proposal_approved", {
    approval_id: approval.approval_id,
    pricing_committed: pricingCommitted,
    customer_email_sent: false,
  });
  return { run: completed, replay: false };
}
