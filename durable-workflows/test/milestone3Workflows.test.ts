import { describe, expect, it } from "vitest";
import { InMemoryWorkflowStore } from "../src/adapters/inMemoryStore.js";
import { D1WorkflowStore } from "../src/adapters/d1Store.js";
import { buildCareStatusSummary, runCareWorkflow } from "../src/core/careWorkflow.js";
import {
  applyCommercialTransition,
  commercialScopeKey,
  ensureCommercialLead,
} from "../src/core/commercialWorkflow.js";
import { replayDeadLetter } from "../src/core/deadLetterReplay.js";
import type { WorkflowRuntime } from "../src/core/intakeWorkflow.js";
import {
  MemoryOnboardingProviders,
  runOnboardingWorkflow,
} from "../src/core/onboardingWorkflow.js";
import { runProposalWorkflow } from "../src/core/proposalWorkflow.js";
import {
  careIdempotencyKey,
  onboardingIdempotencyKey,
  proposalIdempotencyKey,
} from "../src/core/workflowContract.js";
import { TEST_APPROVAL_SECRET } from "./helpers.js";
import { createSqliteD1 } from "./sqliteD1.js";

function runtime(decision: "approved" | "rejected"): WorkflowRuntime {
  return {
    async doStep(_name, fn) {
      return fn();
    },
    async waitForApproval() {
      return { decision, approval_id: "apr_m3" };
    },
  };
}

async function seedQualified(store: InMemoryWorkflowStore | D1WorkflowStore) {
  const scope = commercialScopeKey("rznrlPYZ", "piAiLYG1");
  await ensureCommercialLead(store, "rznrlPYZ", "piAiLYG1");
  await applyCommercialTransition(store, {
    workspaceId: "rznrlPYZ",
    formId: "piAiLYG1",
    requestedStage: "QUALIFIED",
    requestedRevision: 2,
  });
  return scope;
}

async function seedWon(store: InMemoryWorkflowStore | D1WorkflowStore) {
  const scope = await seedQualified(store);
  await applyCommercialTransition(store, {
    workspaceId: "rznrlPYZ",
    formId: "piAiLYG1",
    requestedStage: "PROPOSED",
    requestedRevision: 3,
    draftRef: "draft_001",
    sourceRevision: "src_9",
  });
  await applyCommercialTransition(store, {
    workspaceId: "rznrlPYZ",
    formId: "piAiLYG1",
    requestedStage: "WON",
    requestedRevision: 4,
    eddieApproved: true,
    contractRef: "contract_1",
    serviceRef: "svc_1",
  });
  return scope;
}

describe("milestone 3 workflows", () => {
  it("approves a proposal without sending customer email and is idempotent", async () => {
    const store = new InMemoryWorkflowStore();
    const scope = await seedQualified(store);
    const input = {
      run_id: "run_proposal_1",
      opportunity_ref: scope,
      engagement_ref: "eng_1",
      source_revision: "src_9",
      draft_ref: "draft_001",
      workspace_id: "rznrlPYZ",
      form_id: "piAiLYG1",
      scope_summary: "Website rebuild with fixed scope.",
      requested_revision: 3,
      commit_pricing: true,
    };
    const first = await runProposalWorkflow(
      { store, approvalSecret: TEST_APPROVAL_SECRET },
      runtime("approved"),
      input,
    );
    expect(first.run.status).toBe("completed");
    expect(first.run.idempotency_key).toBe(proposalIdempotencyKey("eng_1", "src_9"));
    const result = JSON.parse(first.run.result_json ?? "{}") as {
      customer_email_sent: boolean;
      pricing_committed: boolean;
    };
    expect(result.customer_email_sent).toBe(false);
    expect(result.pricing_committed).toBe(true);
    const replay = await runProposalWorkflow(
      { store, approvalSecret: TEST_APPROVAL_SECRET },
      runtime("approved"),
      { ...input, run_id: "run_proposal_replay" },
    );
    expect(replay.replay).toBe(true);
    expect(replay.run.run_id).toBe("run_proposal_1");
  });

  it("blocks proposal auto-send and records rejection", async () => {
    const store = new InMemoryWorkflowStore();
    const scope = await seedQualified(store);
    const blocked = await runProposalWorkflow(
      { store, approvalSecret: TEST_APPROVAL_SECRET },
      runtime("approved"),
      {
        run_id: "run_proposal_send",
        opportunity_ref: scope,
        engagement_ref: "eng_send",
        source_revision: "src_1",
        draft_ref: "draft_001",
        workspace_id: "rznrlPYZ",
        form_id: "piAiLYG1",
        scope_summary: "Scope",
        requested_revision: 3,
        auto_send_customer_email: true,
      },
    );
    expect(blocked.run.status).toBe("validation_failed");

    const rejected = await runProposalWorkflow(
      { store, approvalSecret: TEST_APPROVAL_SECRET },
      runtime("rejected"),
      {
        run_id: "run_proposal_reject",
        opportunity_ref: scope,
        engagement_ref: "eng_reject",
        source_revision: "src_2",
        draft_ref: "draft_001",
        workspace_id: "rznrlPYZ",
        form_id: "piAiLYG1",
        scope_summary: "Scope",
        requested_revision: 3,
      },
    );
    expect(rejected.run.status).toBe("rejected");
  });

  it("runs onboarding checklist stubs and waits for approval before customer communication", async () => {
    const store = new D1WorkflowStore(createSqliteD1());
    const scope = await seedWon(store);
    const providers = new MemoryOnboardingProviders();
    const result = await runOnboardingWorkflow(
      { store, approvalSecret: TEST_APPROVAL_SECRET, providers },
      runtime("approved"),
      {
        run_id: "run_onboard_1",
        engagement_ref: "eng_1",
        account_ref: "acct_1",
        service_ref: "svc_1",
        workspace_id: "rznrlPYZ",
        form_id: "piAiLYG1",
        opportunity_ref: scope,
      },
    );
    expect(result.run.status).toBe("completed");
    expect(result.run.idempotency_key).toBe(onboardingIdempotencyKey("acct_1", "svc_1"));
    const payload = JSON.parse(result.run.result_json ?? "{}") as {
      customer_communication_sent: boolean;
      portal_invite_sent: boolean;
    };
    expect(payload.customer_communication_sent).toBe(false);
    expect(payload.portal_invite_sent).toBe(false);
    expect(providers.calls).toEqual([
      "workspace:acct_1",
      "folder:acct_1",
      "record:svc_1",
    ]);
    const steps = await store.listWorkflowSteps("run_onboard_1");
    expect(steps.map((step) => step.step_name)).toContain("wait-eddie-approval");
  });

  it("builds a deterministic care summary and records the next-cycle cursor", async () => {
    const store = new InMemoryWorkflowStore();
    const input = {
      run_id: "run_care_1",
      client_ref: "client_1",
      period_id: "2026-12",
      service_ref: "svc_1",
      metrics: { uptime_ratio: 0.999, incident_count: 0, open_tickets: 0 },
    };
    expect(buildCareStatusSummary(input).next_period_id).toBe("2027-01");
    const result = await runCareWorkflow(
      { store, approvalSecret: TEST_APPROVAL_SECRET },
      runtime("approved"),
      input,
    );
    expect(result.run.status).toBe("completed");
    expect(result.run.idempotency_key).toBe(careIdempotencyKey("client_1", "2026-12"));
    const payload = JSON.parse(result.run.result_json ?? "{}") as {
      client_delivery_sent: boolean;
      next_cycle_cursor: string;
    };
    expect(payload.client_delivery_sent).toBe(false);
    expect(payload.next_cycle_cursor).toBe("2027-01");
  });

  it("dead-letters an unqualified proposal and replays after the opportunity is qualified", async () => {
    const store = new InMemoryWorkflowStore();
    const scope = commercialScopeKey("rznrlPYZ", "piAiLYG1");
    await ensureCommercialLead(store, "rznrlPYZ", "piAiLYG1");
    const input = {
      run_id: "run_proposal_dlq",
      opportunity_ref: scope,
      engagement_ref: "eng_dlq",
      source_revision: "src_dlq",
      draft_ref: "draft_001",
      workspace_id: "rznrlPYZ",
      form_id: "piAiLYG1",
      scope_summary: "Scope",
      requested_revision: 3,
    };
    const failed = await runProposalWorkflow(
      { store, approvalSecret: TEST_APPROVAL_SECRET },
      runtime("approved"),
      input,
    );
    expect(failed.run.status).toBe("dead_lettered");
    const letters = await store.listDeadLetters();
    expect(letters).toHaveLength(1);
    const dry = await replayDeadLetter(
      { store, approvalSecret: TEST_APPROVAL_SECRET },
      letters[0]!.dead_letter_id,
      false,
    );
    expect(dry.dry_run).toBe(true);
    await seedQualified(store);
    const applied = await replayDeadLetter(
      { store, approvalSecret: TEST_APPROVAL_SECRET },
      letters[0]!.dead_letter_id,
      true,
    );
    expect(applied.action).toBe("replay");
    expect(applied.run?.status).toBe("waiting");
    const again = await replayDeadLetter(
      { store, approvalSecret: TEST_APPROVAL_SECRET },
      letters[0]!.dead_letter_id,
      true,
    );
    expect(again.action).toBe("noop");
  });
});
