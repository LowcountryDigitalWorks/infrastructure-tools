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
import { onboardingIdempotencyKey } from "./workflowContract.js";
import type { WorkflowRunRecord } from "./types.js";

export interface OnboardingProviders {
  prepareWorkspace(accountRef: string): Promise<{ stub_ref: string }>;
  prepareFolder(accountRef: string): Promise<{ stub_ref: string }>;
  prepareRecord(serviceRef: string): Promise<{ stub_ref: string }>;
}

export class MemoryOnboardingProviders implements OnboardingProviders {
  readonly calls: string[] = [];

  async prepareWorkspace(accountRef: string): Promise<{ stub_ref: string }> {
    this.calls.push(`workspace:${accountRef}`);
    return { stub_ref: `stub_workspace_${accountRef}` };
  }

  async prepareFolder(accountRef: string): Promise<{ stub_ref: string }> {
    this.calls.push(`folder:${accountRef}`);
    return { stub_ref: `stub_folder_${accountRef}` };
  }

  async prepareRecord(serviceRef: string): Promise<{ stub_ref: string }> {
    this.calls.push(`record:${serviceRef}`);
    return { stub_ref: `stub_record_${serviceRef}` };
  }
}

export interface OnboardingWorkflowInput {
  run_id: string;
  engagement_ref: string;
  account_ref: string;
  service_ref: string;
  workspace_id: string;
  form_id: string;
  opportunity_ref: string;
}

export interface OnboardingWorkflowDeps extends OperatorWorkflowDeps {
  providers: OnboardingProviders;
}

export interface OnboardingWorkflowResult {
  run: WorkflowRunRecord;
  replay: boolean;
}

export async function runOnboardingWorkflow(
  deps: OnboardingWorkflowDeps,
  runtime: WorkflowRuntime,
  input: OnboardingWorkflowInput,
): Promise<OnboardingWorkflowResult> {
  const idempotencyKey = onboardingIdempotencyKey(
    input.account_ref,
    input.service_ref,
  );
  const loaded = await loadOrCreateRun(deps, {
    runId: input.run_id,
    kind: "onboarding",
    idempotencyKey,
    opportunityRef: input.opportunity_ref,
    engagementRef: input.engagement_ref,
    payload: input,
  });
  if (loaded.replay) {
    return { run: loaded.run, replay: true };
  }

  const run = loaded.run;
  const payload = JSON.parse(run.payload_json) as OnboardingWorkflowInput;
  const commercial = await deps.store.getCommercialRecord(payload.opportunity_ref);
  if (
    !commercial ||
    (commercial.stage !== "WON" && commercial.stage !== "ACTIVE") ||
    commercial.service_ref !== payload.service_ref
  ) {
    await deadLetterRun(deps, run, "engagement_not_approved");
    const dead = await deps.store.getWorkflowRun(run.run_id);
    return { run: dead ?? run, replay: false };
  }

  const workspace = await deps.providers.prepareWorkspace(payload.account_ref);
  await recordStep(deps, run.run_id, "prepare-workspace", "completed", workspace);
  const folder = await deps.providers.prepareFolder(payload.account_ref);
  await recordStep(deps, run.run_id, "prepare-folder", "completed", folder);
  const record = await deps.providers.prepareRecord(payload.service_ref);
  await recordStep(deps, run.run_id, "prepare-record", "completed", record);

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
      { reason: "approval_timeout", customer_communication_sent: false },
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
        customer_communication_sent: false,
        portal_invite_sent: false,
      },
      true,
    );
    await writeAudit(deps, run.run_id, "onboarding_rejected", {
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
      checklist: {
        workspace: workspace.stub_ref,
        folder: folder.stub_ref,
        record: record.stub_ref,
      },
      customer_communication_authorized: true,
      customer_communication_sent: false,
      portal_invite_sent: false,
    },
    true,
  );
  await recordStep(deps, run.run_id, "record-decision", "approved", {
    customer_communication_sent: false,
    portal_invite_sent: false,
  });
  await writeAudit(deps, run.run_id, "onboarding_approved", {
    approval_id: approval.approval_id,
    customer_communication_sent: false,
  });
  return { run: completed, replay: false };
}
