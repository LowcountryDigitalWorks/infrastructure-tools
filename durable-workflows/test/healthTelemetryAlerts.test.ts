import { describe, expect, it } from "vitest";
import { MemoryClientOpsArtifactStore } from "../src/client-ops/artifactStore.js";
import type { WorkflowRuntime } from "../src/core/intakeWorkflow.js";
import { APPROVAL_EVENT_TYPE } from "../src/core/workflowContract.js";
import { MemoryHealthArtifactStore } from "../src/health-telemetry/artifactStore.js";
import { collectClientHealth } from "../src/health-telemetry/collect.js";
import { runHealthAlertWorkflow } from "../src/health-telemetry/healthAlertWorkflow.js";
import { runPovFromTelemetryWorkflow } from "../src/health-telemetry/povHandoffWorkflow.js";
import { validateCollectHealthInput } from "../src/health-telemetry/validate.js";

function runtime(decision: "approved" | "rejected"): WorkflowRuntime {
  return {
    async doStep(_name, fn) {
      return fn();
    },
    async waitForApproval(name) {
      expect(name).toBe("eddie-approval");
      return { decision, approval_id: "apr_health" };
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

const unhealthyPayload = {
  operation_ref: "op_health_alert",
  client_name: "Harbor Light Bakery",
  domain: "harborlightbakery.example",
  billing_period: "2026-12",
  now: "2026-12-25T00:00:00.000Z",
  wqt_artifact: { score: 80, previous_score: 93 },
  reputation_previous: {
    review_count: 20,
    average_rating: 4.9,
    captured_at: "2026-11-30T00:00:00.000Z",
  },
  reputation_current: {
    review_count: 21,
    average_rating: 4.6,
    captured_at: "2026-12-25T00:00:00.000Z",
  },
  https_fixture: { status_code: 503, latency_ms: 18 },
  ssl_fixture: { expires_at: "2026-12-30T00:00:00.000Z", issuer: "Example CA" },
  completed_care_tasks: ["Checked uptime"],
  next_month_priorities: ["Restore HTTPS"],
};

async function unhealthyEvaluation() {
  const validated = validateCollectHealthInput(unhealthyPayload);
  if (!validated.ok) {
    throw new Error(validated.reasons.join(","));
  }
  const collected = await collectClientHealth(validated.value);
  if (!collected.ok) {
    throw new Error(collected.reasons.join(","));
  }
  return { validated: validated.value, evaluation: collected.value };
}

describe("health telemetry approval gating", () => {
  it("pauses proactive health alerts on eddie-approval and never marks them sent", async () => {
    const { evaluation } = await unhealthyEvaluation();
    expect(evaluation.alerts.length).toBeGreaterThan(0);
    const artifacts = new MemoryHealthArtifactStore();

    const waiting = await runHealthAlertWorkflow({ artifacts }, hangingRuntime(), {
      run_id: "run_alert_wait",
      evaluation,
    });
    expect(waiting.record.status).toBe("waiting");
    expect(waiting.record.ready_to_send).toBe(false);
    expect(waiting.record.email_sent).toBe(false);
    expect(waiting.record.message_sent).toBe(false);
    expect(waiting.record.approval_event_type).toBe("eddie-approval");
    expect(waiting.record.html).toContain("eddie-approval");

    const approved = await runHealthAlertWorkflow({ artifacts }, runtime("approved"), {
      run_id: "run_alert_approve",
      evaluation,
    });
    expect(approved.record.status).toBe("ready_to_send");
    expect(approved.record.ready_to_send).toBe(true);
    expect(approved.record.email_sent).toBe(false);
    expect(approved.record.message_sent).toBe(false);
  });

  it("blocks auto-send and keeps rejected alerts unsent", async () => {
    const { evaluation } = await unhealthyEvaluation();
    const artifacts = new MemoryHealthArtifactStore();
    const blocked = await runHealthAlertWorkflow({ artifacts }, runtime("approved"), {
      run_id: "run_alert_send",
      evaluation,
      auto_send: true,
    });
    expect(blocked.record.status).toBe("validation_failed");
    expect(blocked.record.reasons).toContain("auto_send_forbidden");

    const rejected = await runHealthAlertWorkflow(
      { artifacts: new MemoryHealthArtifactStore() },
      runtime("rejected"),
      { run_id: "run_alert_reject", evaluation },
    );
    expect(rejected.record.status).toBe("rejected");
    expect(rejected.record.ready_to_send).toBe(false);
    expect(rejected.record.email_sent).toBe(false);
  });

  it("pauses telemetry-built proof-of-value reports on eddie-approval", async () => {
    const { validated, evaluation } = await unhealthyEvaluation();
    const artifacts = new MemoryClientOpsArtifactStore();
    const waiting = await runPovFromTelemetryWorkflow(
      { artifacts },
      hangingRuntime(),
      {
        run_id: "run_pov_telemetry_wait",
        evaluation,
        billing_period: validated.billing_period,
        care: validated.care,
      },
    );
    expect(waiting.record.status).toBe("waiting");
    expect(waiting.record.ready_to_send).toBe(false);
    expect(waiting.record.email_sent).toBe(false);
    expect(waiting.record.approval_event_type).toBe("eddie-approval");
    expect(waiting.record.markdown).toContain("Monthly proof of value");
  });
});
