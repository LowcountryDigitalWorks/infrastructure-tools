import { describe, expect, it } from "vitest";
import { InMemoryWorkflowStore } from "../src/adapters/inMemoryStore.js";
import { MemoryFormalooClient } from "../src/adapters/memoryFormaloo.js";
import {
  recordInboundEvent,
  runIntakeWorkflow,
  type WorkflowRuntime,
} from "../src/core/intakeWorkflow.js";
import { TEST_APPROVAL_SECRET, sampleEvent } from "./helpers.js";

function runtimeWithApproval(
  decision: "approved" | "rejected",
): WorkflowRuntime {
  return {
    async doStep(_name, fn) {
      return fn();
    },
    async waitForApproval() {
      return { decision, approval_id: "apr_test" };
    },
  };
}

describe("intake workflow orchestration", () => {
  it("runs validate -> approval -> verified Formaloo write -> receipt", async () => {
    const store = new InMemoryWorkflowStore();
    const formaloo = new MemoryFormalooClient();
    const event = sampleEvent();
    const result = await runIntakeWorkflow(
      { store, formaloo, approvalSecret: TEST_APPROVAL_SECRET },
      runtimeWithApproval("approved"),
      { rawBody: JSON.stringify(event), event },
    );
    expect(result.receipt.status).toBe("COMPLETED");
    expect(result.receipt.readback_verified).toBe(true);
    expect(result.receipt.formaloo_record_id).toBe("row_1");
    expect(formaloo.createCalls).toBe(1);
    const stored = await store.getReceiptByWorkflowId(event.event_id);
    expect(stored?.status).toBe("COMPLETED");
  });

  it("persists REJECTED without writing to Formaloo", async () => {
    const store = new InMemoryWorkflowStore();
    const formaloo = new MemoryFormalooClient();
    const event = sampleEvent({ event_id: "evt_reject_001" });
    const result = await runIntakeWorkflow(
      { store, formaloo, approvalSecret: TEST_APPROVAL_SECRET },
      runtimeWithApproval("rejected"),
      { rawBody: JSON.stringify(event), event },
    );
    expect(result.receipt.status).toBe("REJECTED");
    expect(formaloo.createCalls).toBe(0);
  });

  it("persists HELD when Formaloo half-succeeds", async () => {
    const store = new InMemoryWorkflowStore();
    const formaloo = new MemoryFormalooClient();
    formaloo.failNextCreate = "half_mismatch";
    const event = sampleEvent({ event_id: "evt_hold_001" });
    const result = await runIntakeWorkflow(
      { store, formaloo, approvalSecret: TEST_APPROVAL_SECRET },
      runtimeWithApproval("approved"),
      { rawBody: JSON.stringify(event), event },
    );
    expect(result.receipt.status).toBe("HELD");
    expect(result.receipt.readback_verified).toBe(false);
    expect(formaloo.createCalls).toBe(1);
  });

  it("treats a replayed event_id or idempotency_key as a permanent duplicate only after start is confirmed", async () => {
    const store = new InMemoryWorkflowStore();
    const event = sampleEvent();
    const raw = JSON.stringify(event);
    expect((await recordInboundEvent(store, event, raw)).kind).toBe("start");
    expect((await recordInboundEvent(store, event, raw)).kind).toBe("retry_start");
    await store.updateProcessedEventStatus(event.idempotency_key, "started");
    expect((await recordInboundEvent(store, event, raw)).kind).toBe("duplicate");
    expect(
      (
        await recordInboundEvent(
          store,
          sampleEvent({ event_id: "evt_other", idempotency_key: event.idempotency_key }),
          raw,
        )
      ).kind,
    ).toBe("duplicate");
  });
});
