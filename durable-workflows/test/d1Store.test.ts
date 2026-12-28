import { describe, expect, it } from "vitest";
import { D1WorkflowStore } from "../src/adapters/d1Store.js";
import { createSqliteD1 } from "./sqliteD1.js";

describe("D1WorkflowStore", () => {
  it("applies the init migration and reports schema status", async () => {
    const store = new D1WorkflowStore(createSqliteD1());
    const schema = await store.getSchemaStatus();
    expect(schema.ok).toBe(true);
    expect(schema.missing_tables).toEqual([]);
  });

  it("dedupes on composite key and payload digest, not Formaloo event_id", async () => {
    const store = new D1WorkflowStore(createSqliteD1());
    const record = {
      dedupe_key: "dedupe_d1_1",
      event_id: "xEJsGn",
      idempotency_key: "idem_d1_1",
      payload_sha256: "digest_d1_1",
      source: "formaloo",
      workspace_id: "rznrlPYZ",
      form_id: "piAiLYG1",
      row_slug: "row_1",
      event_type: "form_submit",
      source_updated_at: "2026-12-02T22:56:14.191140Z",
      revision: 1,
      payload_json: "{}",
      received_at: "2026-12-24T09:00:00.000Z",
      workflow_id: "evt_d1_1",
      status: "accepted",
    };
    expect(await store.insertProcessedEvent(record)).toBe("inserted");
    expect(await store.insertProcessedEvent(record)).toBe("duplicate");
    expect(
      await store.insertProcessedEvent({
        ...record,
        dedupe_key: "dedupe_d1_2",
        idempotency_key: "idem_d1_2",
        payload_sha256: "digest_d1_2",
        event_type: "row_update",
        source_updated_at: "2026-12-02T23:00:00.000Z",
      }),
    ).toBe("inserted");
  });

  it("consumes an approval request only once", async () => {
    const store = new D1WorkflowStore(createSqliteD1());
    await store.insertApprovalRequest({
      approval_id: "apr_d1",
      workflow_id: "evt_d1_1",
      event_id: "evt_d1_1",
      approve_token_hash: "aaa",
      reject_token_hash: "bbb",
      status: "pending",
      expires_at: "2099-01-01T00:00:00.000Z",
      consumed_at: null,
      decision: null,
      created_at: "2026-12-24T09:00:00.000Z",
    });
    expect(
      await store.consumeApprovalRequest(
        "apr_d1",
        "approved",
        "2026-12-24T10:00:00.000Z",
      ),
    ).toBe("consumed");
    expect(
      await store.consumeApprovalRequest(
        "apr_d1",
        "approved",
        "2026-12-24T10:01:00.000Z",
      ),
    ).toBe("already_consumed");
  });

  it("accepts an approval only after token and workflow checks, then allows delivery retry", async () => {
    const store = new D1WorkflowStore(createSqliteD1());
    await store.insertApprovalRequest({
      approval_id: "apr_d1_delivery",
      workflow_id: "evt_d1_1",
      event_id: "evt_d1_1",
      approve_token_hash: "approve-hash",
      reject_token_hash: "reject-hash",
      status: "pending",
      expires_at: "2099-01-01T00:00:00.000Z",
      consumed_at: null,
      decision: null,
      created_at: "2026-12-24T09:00:00.000Z",
    });
    expect(
      await store.acceptApprovalDecision({
        approvalId: "apr_d1_delivery",
        workflowId: "evt_d1_1",
        decision: "approved",
        tokenHash: "wrong-hash",
        acceptedAt: "2026-12-24T10:00:00.000Z",
      }),
    ).toBe("token_mismatch");
    expect((await store.getApprovalRequest("apr_d1_delivery"))?.status).toBe(
      "pending",
    );
    expect(
      await store.acceptApprovalDecision({
        approvalId: "apr_d1_delivery",
        workflowId: "evt_d1_1",
        decision: "approved",
        tokenHash: "approve-hash",
        acceptedAt: "2026-12-24T10:00:00.000Z",
      }),
    ).toBe("accepted");
    await store.markApprovalDispatchUnknown("apr_d1_delivery");
    expect(
      await store.acceptApprovalDecision({
        approvalId: "apr_d1_delivery",
        workflowId: "evt_d1_1",
        decision: "approved",
        tokenHash: "approve-hash",
        acceptedAt: "2026-12-24T10:01:00.000Z",
      }),
    ).toBe("retry_delivery");
    expect(
      await store.acceptApprovalDecision({
        approvalId: "apr_d1_delivery",
        workflowId: "evt_d1_1",
        decision: "rejected",
        tokenHash: "reject-hash",
        acceptedAt: "2026-12-24T10:02:00.000Z",
      }),
    ).toBe("decision_conflict");
    await store.markApprovalApplied("apr_d1_delivery", "2026-12-24T10:03:00.000Z");
    expect(
      await store.acceptApprovalDecision({
        approvalId: "apr_d1_delivery",
        workflowId: "evt_d1_1",
        decision: "approved",
        tokenHash: "approve-hash",
        acceptedAt: "2026-12-24T10:04:00.000Z",
      }),
    ).toBe("already_applied");
  });
});
