import { describe, expect, it } from "vitest";
import { InMemoryWorkflowStore } from "../src/adapters/inMemoryStore.js";
import { MemoryFormalooClient } from "../src/adapters/memoryFormaloo.js";
import { reconcileD1AgainstFormaloo } from "../src/core/reconcile.js";
import type { StoredReceipt } from "../src/core/types.js";

function receipt(overrides: Partial<StoredReceipt>): StoredReceipt {
  return {
    receipt_id: "rcpt_1",
    workflow_id: "evt_1",
    event_id: "evt_1",
    status: "COMPLETED",
    formaloo_record_id: "row_1",
    readback_verified: true,
    ambiguous_hold_reason: null,
    completed_at: "2026-12-24T09:00:00.000Z",
    normalized_payload_json: null,
    expected_fields_json: JSON.stringify({ email: "ada@example.invalid" }),
    created_at: "2026-12-24T09:00:00.000Z",
    ...overrides,
  };
}

describe("D1 vs Formaloo drift reconciliation", () => {
  it("emits missing records, field mismatches, and unverified writes", async () => {
    const store = new InMemoryWorkflowStore();
    const formaloo = new MemoryFormalooClient();

    await store.upsertReceipt(receipt({}));
    await store.upsertReceipt(
      receipt({
        receipt_id: "rcpt_2",
        workflow_id: "evt_2",
        event_id: "evt_2",
        formaloo_record_id: "row_missing",
      }),
    );
    await store.upsertReceipt(
      receipt({
        receipt_id: "rcpt_3",
        workflow_id: "evt_3",
        event_id: "evt_3",
        status: "AMBIGUOUS_HOLD",
        formaloo_record_id: "row_3",
        readback_verified: false,
        ambiguous_hold_reason: "readback_field_mismatch:summary",
      }),
    );

    formaloo.records.set("row_1", {
      id: "row_1",
      form_id: "piAiLYG1",
      fields: { email: "drifted@example.invalid" },
    });
    formaloo.records.set("row_3", {
      id: "row_3",
      form_id: "piAiLYG1",
      fields: { email: "hold@example.invalid" },
    });

    const report = await reconcileD1AgainstFormaloo(
      { store, formaloo, runId: "recon_test" },
      "piAiLYG1",
    );

    expect(report.checked_receipts).toBe(3);
    expect(report.missing_records).toEqual([
      {
        receipt_id: "rcpt_2",
        workflow_id: "evt_2",
        formaloo_record_id: "row_missing",
      },
    ]);
    expect(report.field_mismatches[0]?.mismatches).toContain("email");
    expect(report.unverified_writes.map((item) => item.receipt_id)).toContain(
      "rcpt_3",
    );
    expect(store.listReconciliationRuns()).toHaveLength(1);
  });
});
