import { describe, expect, it } from "vitest";
import { MemoryClientOpsArtifactStore } from "../src/client-ops/artifactStore.js";
import {
  runOnboardingPacketWorkflow,
  runProofOfValueWorkflow,
} from "../src/client-ops/clientOpsWorkflow.js";
import type { WorkflowRuntime } from "../src/core/intakeWorkflow.js";
import { APPROVAL_EVENT_TYPE } from "../src/core/workflowContract.js";

function runtime(decision: "approved" | "rejected"): WorkflowRuntime {
  return {
    async doStep(_name, fn) {
      return fn();
    },
    async waitForApproval(name) {
      expect(name).toBe("eddie-approval");
      return { decision, approval_id: "apr_client_ops" };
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

const onboardingPayload = {
  operation_ref: "op_onboard_gate",
  client_name: "Harbor Light Bakery",
  contact_name: "Maya Chen",
  package_sku: "astro-site-build",
  billing_rail: "mercury_ach",
  start_date: "2027-01-06",
  target_launch_date: "2027-02-03",
};

const povPayload = {
  operation_ref: "op_pov_gate",
  client_name: "Harbor Light Bakery",
  domain: "https://harborlightbakery.example",
  billing_period: "2026-12",
  uptime_pct: 99.9,
  wqt_quality_score: 90,
  wqt_quality_delta: -1,
  ssl_security_summary: "Certificate renews in 40 days.",
  review_count: 12,
  rating_delta: 0,
  completed_care_tasks: ["Checked uptime"],
  next_month_priorities: ["Review forms"],
};

describe("client-ops workflow gating", () => {
  it("pauses onboarding packets on eddie-approval and never marks them sent", async () => {
    const artifacts = new MemoryClientOpsArtifactStore();
    const waiting = await runOnboardingPacketWorkflow(
      { artifacts },
      hangingRuntime(),
      { run_id: "run_packet_wait", payload: onboardingPayload },
    );
    expect(waiting.record.status).toBe("waiting");
    expect(waiting.record.ready_to_send).toBe(false);
    expect(waiting.record.email_sent).toBe(false);
    expect(waiting.record.message_sent).toBe(false);
    expect(waiting.record.approval_event_type).toBe("eddie-approval");
    expect(waiting.record.html).toContain("Harbor Light Bakery");

    const approved = await runOnboardingPacketWorkflow(
      { artifacts },
      runtime("approved"),
      { run_id: "run_packet_approve", payload: onboardingPayload },
    );
    expect(approved.record.status).toBe("ready_to_send");
    expect(approved.record.ready_to_send).toBe(true);
    expect(approved.record.email_sent).toBe(false);
    expect(approved.record.message_sent).toBe(false);

    const replay = await runOnboardingPacketWorkflow(
      { artifacts },
      runtime("approved"),
      { run_id: "run_packet_replay", payload: onboardingPayload },
    );
    expect(replay.replay).toBe(true);
    expect(replay.record.run_id).toBe("run_packet_wait");
  });

  it("keeps rejected proof-of-value reports unsent and blocks auto-send", async () => {
    const artifacts = new MemoryClientOpsArtifactStore();
    const rejected = await runProofOfValueWorkflow(
      { artifacts },
      runtime("rejected"),
      { run_id: "run_pov_reject", payload: povPayload },
    );
    expect(rejected.record.status).toBe("rejected");
    expect(rejected.record.ready_to_send).toBe(false);
    expect(rejected.record.email_sent).toBe(false);

    const blocked = await runProofOfValueWorkflow(
      { artifacts },
      runtime("approved"),
      { run_id: "run_pov_send", payload: povPayload, auto_send: true },
    );
    expect(blocked.record.status).toBe("validation_failed");
    expect(blocked.record.reasons).toContain("auto_send_forbidden");
    expect(blocked.record.email_sent).toBe(false);
  });

  it("fails closed on missing workflow fields without writing a ready artifact", async () => {
    const artifacts = new MemoryClientOpsArtifactStore();
    const failed = await runOnboardingPacketWorkflow(
      { artifacts },
      runtime("approved"),
      { run_id: "run_packet_invalid", payload: { operation_ref: "op_bad" } },
    );
    expect(failed.record.status).toBe("validation_failed");
    expect(failed.record.ready_to_send).toBe(false);
    expect(await artifacts.get("op_bad", "onboarding_packet")).toBeNull();
  });
});
