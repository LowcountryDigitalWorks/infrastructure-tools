import { describe, expect, it } from "vitest";
import type { WorkflowRuntime } from "../src/core/intakeWorkflow.js";
import { APPROVAL_EVENT_TYPE } from "../src/core/workflowContract.js";
import { MemoryProposalOpsArtifactStore } from "../src/proposal-ops/artifactStore.js";
import { runProposalOpsWorkflow } from "../src/proposal-ops/proposalWorkflow.js";

function runtime(decision: "approved" | "rejected"): WorkflowRuntime {
  return {
    async doStep(_name, fn) {
      return fn();
    },
    async waitForApproval(name) {
      expect(name).toBe("eddie-approval");
      return { decision, approval_id: "apr_proposal_ops" };
    },
  };
}

function hangingRuntime(): WorkflowRuntime {
  return {
    async doStep(_name, fn) {
      return fn();
    },
    async waitForApproval(name) {
      expect(name).toBe(APPROVAL_EVENT_TYPE);
      throw new Error("waiting_for_approval");
    },
  };
}

const payload = {
  operation_ref: "op_proposal_gate",
  client_name: "Harbor Light Bakery",
  contact_name: "Maya Chen",
  package_sku: "astro-site-build",
  scope_summary: "Five-page Astro rebuild.",
  start_date: "2027-01-06",
  target_date: "2027-02-03",
};

describe("proposal-ops workflow gating", () => {
  it("pauses generated packets on eddie-approval and never marks them sent", async () => {
    const artifacts = new MemoryProposalOpsArtifactStore();
    const waiting = await runProposalOpsWorkflow(
      { artifacts },
      hangingRuntime(),
      { run_id: "run_proposal_wait", payload },
    );
    expect(waiting.record.status).toBe("waiting");
    expect(waiting.record.ready_to_send).toBe(false);
    expect(waiting.record.email_sent).toBe(false);
    expect(waiting.record.message_sent).toBe(false);
    expect(waiting.record.approval_event_type).toBe("eddie-approval");
    expect(waiting.record.html).toContain("Harbor Light Bakery");
    expect(waiting.record.sow_markdown).toContain("[REVIEW BEFORE SIGNATURE]");

    const approved = await runProposalOpsWorkflow(
      { artifacts },
      runtime("approved"),
      { run_id: "run_proposal_approve", payload },
    );
    expect(approved.record.status).toBe("ready_to_send");
    expect(approved.record.ready_to_send).toBe(true);
    expect(approved.record.email_sent).toBe(false);
    expect(approved.record.message_sent).toBe(false);

    const replay = await runProposalOpsWorkflow(
      { artifacts },
      runtime("approved"),
      { run_id: "run_proposal_replay", payload },
    );
    expect(replay.replay).toBe(true);
    expect(replay.record.run_id).toBe("run_proposal_wait");
  });

  it("keeps rejected packets unsent and blocks auto-send", async () => {
    const artifacts = new MemoryProposalOpsArtifactStore();
    const rejected = await runProposalOpsWorkflow(
      { artifacts },
      runtime("rejected"),
      { run_id: "run_proposal_reject", payload },
    );
    expect(rejected.record.status).toBe("rejected");
    expect(rejected.record.ready_to_send).toBe(false);
    expect(rejected.record.email_sent).toBe(false);

    const blocked = await runProposalOpsWorkflow(
      { artifacts },
      runtime("approved"),
      { run_id: "run_proposal_send", payload, auto_send: true },
    );
    expect(blocked.record.status).toBe("validation_failed");
    expect(blocked.record.reasons).toContain("auto_send_forbidden");
    expect(blocked.record.email_sent).toBe(false);
  });

  it("fails closed on missing workflow fields without writing a ready artifact", async () => {
    const artifacts = new MemoryProposalOpsArtifactStore();
    const failed = await runProposalOpsWorkflow(
      { artifacts },
      runtime("approved"),
      { run_id: "run_proposal_invalid", payload: { operation_ref: "op_bad" } },
    );
    expect(failed.record.status).toBe("validation_failed");
    expect(failed.record.ready_to_send).toBe(false);
    expect(await artifacts.get("op_bad")).toBeNull();
  });
});
