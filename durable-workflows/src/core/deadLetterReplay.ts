import {
  runBillingReviewWorkflow,
  type BillingReviewWorkflowInput,
} from "../billing/billingWorkflowBridge.js";
import { runCareWorkflow, type CareWorkflowInput } from "./careWorkflow.js";
import type { WorkflowRuntime } from "./intakeWorkflow.js";
import {
  MemoryOnboardingProviders,
  runOnboardingWorkflow,
  type OnboardingWorkflowInput,
} from "./onboardingWorkflow.js";
import {
  operatorNowIso,
  writeAudit,
  type OperatorWorkflowDeps,
} from "./operatorRuntime.js";
import {
  runProposalWorkflow,
  type ProposalWorkflowInput,
} from "./proposalWorkflow.js";
import type { DeadLetterRecord, WorkflowRunRecord, WorkflowStore } from "./types.js";

export interface DeadLetterReplayResult {
  dry_run: boolean;
  dead_letter: DeadLetterRecord;
  run: WorkflowRunRecord | null;
  action: "noop" | "replay" | "missing";
}

function resumeRuntime(store: WorkflowStore, runId: string): WorkflowRuntime {
  return {
    async doStep(_name, fn) {
      return fn();
    },
    async waitForApproval() {
      const approval = await store.getApprovalRequestByWorkflowId(runId);
      if (approval?.status === "consumed" && approval.decision) {
        return { decision: approval.decision, approval_id: approval.approval_id };
      }
      throw new Error("waiting_for_approval");
    },
  };
}

export async function replayDeadLetter(
  deps: OperatorWorkflowDeps,
  deadLetterId: string,
  apply: boolean,
): Promise<DeadLetterReplayResult> {
  const letter = await deps.store.getDeadLetter(deadLetterId);
  if (!letter) {
    return {
      dry_run: !apply,
      dead_letter: {
        dead_letter_id: deadLetterId,
        run_id: "",
        workflow_kind: "proposal",
        reason: "missing",
        payload_json: "{}",
        status: "open",
        created_at: operatorNowIso(deps),
        replayed_at: null,
      },
      run: null,
      action: "missing",
    };
  }

  const run = await deps.store.getWorkflowRun(letter.run_id);
  if (!apply) {
    return { dry_run: true, dead_letter: letter, run, action: "replay" };
  }

  if (letter.status === "replayed") {
    return { dry_run: false, dead_letter: letter, run, action: "noop" };
  }

  if (run) {
    await deps.store.upsertWorkflowRun({
      ...run,
      status: "running",
      completed_at: null,
      updated_at: operatorNowIso(deps),
    });
  }

  const runtime = resumeRuntime(deps.store, letter.run_id);
  switch (letter.workflow_kind) {
    case "proposal":
      await runProposalWorkflow(
        deps,
        runtime,
        JSON.parse(letter.payload_json) as ProposalWorkflowInput,
      );
      break;
    case "onboarding":
      await runOnboardingWorkflow(
        { ...deps, providers: new MemoryOnboardingProviders() },
        runtime,
        JSON.parse(letter.payload_json) as OnboardingWorkflowInput,
      );
      break;
    case "care":
      await runCareWorkflow(
        deps,
        runtime,
        JSON.parse(letter.payload_json) as CareWorkflowInput,
      );
      break;
    case "billing":
      await runBillingReviewWorkflow(
        deps,
        runtime,
        JSON.parse(letter.payload_json) as BillingReviewWorkflowInput,
      );
      break;
    case "intake":
      break;
    default: {
      const exhaustive: never = letter.workflow_kind;
      throw new Error(`unsupported_workflow_kind:${exhaustive}`);
    }
  }

  const updated: DeadLetterRecord = {
    ...letter,
    status: "replayed",
    replayed_at: operatorNowIso(deps),
  };
  await deps.store.updateDeadLetter(updated);
  await writeAudit(deps, letter.run_id, "dead_letter_replayed", {
    dead_letter_id: deadLetterId,
  });
  return {
    dry_run: false,
    dead_letter: updated,
    run: await deps.store.getWorkflowRun(letter.run_id),
    action: "replay",
  };
}
