import { describe, expect, it } from "vitest";
import { InMemoryWorkflowStore } from "../src/adapters/inMemoryStore.js";
import { MemoryFormalooClient } from "../src/adapters/memoryFormaloo.js";
import { createApprovalTokenPair, hashApprovalToken } from "../src/core/approvals.js";
import {
  handleApproval,
  handleHealth,
  handleScheduled,
  handleWebhook,
  type Env,
  type WorkflowBindingLike,
} from "../src/handlers.js";
import {
  TEST_APPROVAL_SECRET,
  TEST_FORMALOO_WEBHOOK_SECRET,
  TEST_WEBHOOK_SECRET,
  formalooWebhookRequest,
  sampleEvent,
  signedWebhookRequest,
} from "./helpers.js";

function fakeEnv(workflow: WorkflowBindingLike): Env {
  return {
    DB: {
      prepare() {
        throw new Error("D1 should not be used when a store is injected");
      },
    },
    INTAKE_WORKFLOW: workflow,
    WEBHOOK_HMAC_SECRET: TEST_WEBHOOK_SECRET,
    FORMALOO_WEBHOOK_SECRET: TEST_FORMALOO_WEBHOOK_SECRET,
    APPROVAL_HMAC_SECRET: TEST_APPROVAL_SECRET,
    FORMALOO_API_KEY: "test-key",
    FORMALOO_API_TOKEN: "test-token",
    FORMALOO_WORKSPACE_ID: "rznrlPYZ",
    FORMALOO_FORM_ID: "piAiLYG1",
  };
}

function unusedWorkflow(): WorkflowBindingLike {
  return {
    async create(options) {
      return { id: options.id };
    },
    async get() {
      throw new Error("unused");
    },
  };
}

describe("worker HTTP adapter", () => {
  it("rejects unsigned webhooks fail-closed", async () => {
    const store = new InMemoryWorkflowStore();
    const created: string[] = [];
    const env = fakeEnv({
      async create(options) {
        created.push(options.id);
        return { id: options.id };
      },
      async get() {
        throw new Error("unused");
      },
    });
    const response = await handleWebhook(
      new Request("https://example.invalid/webhooks/formaloo", {
        method: "POST",
        body: JSON.stringify(sampleEvent()),
      }),
      env,
      store,
    );
    expect(response.status).toBe(401);
    expect(created).toEqual([]);
  });

  it("starts a workflow for a valid signed intake and ignores permanent replays", async () => {
    const store = new InMemoryWorkflowStore();
    const created: string[] = [];
    const env = fakeEnv({
      async create(options) {
        created.push(options.id);
        return { id: options.id };
      },
      async get() {
        throw new Error("unused");
      },
    });
    const event = sampleEvent();
    const first = await handleWebhook(await signedWebhookRequest(event), env, store);
    const second = await handleWebhook(await signedWebhookRequest(event), env, store);
    expect(first.status).toBe(200);
    expect(await first.text()).toBe("");
    expect(first.headers.get("x-ldw-intake-status")).toBe("accepted");
    expect(second.status).toBe(200);
    expect(await second.text()).toBe("");
    expect(second.headers.get("x-ldw-intake-status")).toBe("duplicate-ignored");
    expect(created).toEqual(["evt_synth_001"]);
  });

  it("accepts a Formaloo token webhook only after live row read-back", async () => {
    const store = new InMemoryWorkflowStore();
    const formaloo = new MemoryFormalooClient();
    formaloo.records.set("ZNtjCuScAjt349Rf", {
      id: "ZNtjCuScAjt349Rf",
      form_id: "piAiLYG1",
      fields: { Shq0yQ48: "op_lab_9" },
    });
    const created: string[] = [];
    const env = fakeEnv({
      async create(options) {
        created.push(options.id);
        return { id: options.id };
      },
      async get() {
        throw new Error("unused");
      },
    });
    const body = {
      event_type: "form_submit",
      event_id: "xEJsGn",
      slug: "ZNtjCuScAjt349Rf",
      updated_at: "2026-12-02T22:56:14.191140Z",
      data: { Shq0yQ48: "op_lab_9" },
      rendered_data: [{ slug: "Shq0yQ48", alias: "operation_ref", value: "op_lab_9" }],
      readable_data: { "Synthetic operation reference": "op_lab_9" },
    };
    const denied = await handleWebhook(
      formalooWebhookRequest(body, "wrong-token"),
      env,
      store,
      formaloo,
    );
    expect(denied.status).toBe(401);

    const first = await handleWebhook(
      formalooWebhookRequest(body),
      env,
      store,
      formaloo,
    );
    const replay = await handleWebhook(
      formalooWebhookRequest(body),
      env,
      store,
      formaloo,
    );
    expect(first.status).toBe(200);
    expect(await first.text()).toBe("");
    expect(replay.status).toBe(200);
    expect(replay.headers.get("x-ldw-intake-status")).toBe("duplicate-ignored");
    expect(created).toHaveLength(1);
    expect(formaloo.getCalls).toBeGreaterThan(0);
  });

  it("does not treat a reused Formaloo event_id as a duplicate across update", async () => {
    const store = new InMemoryWorkflowStore();
    const formaloo = new MemoryFormalooClient();
    formaloo.records.set("ZNtjCuScAjt349Rf", {
      id: "ZNtjCuScAjt349Rf",
      form_id: "piAiLYG1",
      fields: { Shq0yQ48: "op_lab_9" },
    });
    const created: string[] = [];
    const env = fakeEnv({
      async create(options) {
        created.push(options.id);
        return { id: options.id };
      },
      async get() {
        throw new Error("unused");
      },
    });
    const submit = {
      event_type: "form_submit",
      event_id: "xEJsGn",
      slug: "ZNtjCuScAjt349Rf",
      updated_at: "2026-12-02T22:56:14.191140Z",
      data: { Shq0yQ48: "op_lab_9" },
    };
    const update = {
      ...submit,
      event_type: "row_update",
      updated_at: "2026-12-02T23:10:00.000000Z",
    };
    const first = await handleWebhook(formalooWebhookRequest(submit), env, store, formaloo);
    const second = await handleWebhook(formalooWebhookRequest(update), env, store, formaloo);
    expect(first.headers.get("x-ldw-intake-status")).toBe("accepted");
    expect(second.headers.get("x-ldw-intake-status")).toBe("accepted");
    expect(created).toHaveLength(2);
  });

  it("forwards a verified single-use approval token to the waiting workflow", async () => {
    const store = new InMemoryWorkflowStore();
    const sent: unknown[] = [];
    const env = fakeEnv({
      async create(options) {
        return { id: options.id };
      },
      async get() {
        return {
          async sendEvent(event) {
            sent.push(event);
          },
        };
      },
    });
    const pair = await createApprovalTokenPair({
      secret: TEST_APPROVAL_SECRET,
      workflowId: "evt_synth_001",
    });
    await store.insertApprovalRequest({
      approval_id: pair.approval_id,
      workflow_id: "evt_synth_001",
      event_id: "evt_synth_001",
      approve_token_hash: await hashApprovalToken(pair.approve_token),
      reject_token_hash: await hashApprovalToken(pair.reject_token),
      status: "pending",
      expires_at: pair.expires_at,
      consumed_at: null,
      decision: null,
      created_at: new Date().toISOString(),
    });

    const first = await handleApproval(
      new Request("https://example.invalid/approvals/token", { method: "POST" }),
      env,
      pair.approve_token,
      store,
    );
    const second = await handleApproval(
      new Request("https://example.invalid/approvals/token", { method: "POST" }),
      env,
      pair.approve_token,
      store,
    );
    expect(first.status).toBe(200);
    // Delivered over transport, but no application receipt exists yet: not applied, and no resend.
    expect(second.status).toBe(503);
    expect(sent).toHaveLength(1);
    expect((await store.getApprovalRequest(pair.approval_id))?.status).toBe("delivered");
  });

  it("retries workflow start after a transient create failure instead of dropping intake", async () => {
    const store = new InMemoryWorkflowStore();
    const created: string[] = [];
    let attempts = 0;
    const env = fakeEnv({
      async create(options) {
        attempts += 1;
        if (attempts === 1) {
          throw new Error("transient create failure");
        }
        created.push(options.id);
        return { id: options.id };
      },
      async get() {
        throw new Error("unused");
      },
    });
    const event = sampleEvent();
    const first = await handleWebhook(await signedWebhookRequest(event), env, store);
    expect(first.status).toBe(500);
    expect(await first.json()).toEqual({ error: "workflow_create_failed" });
    expect(
      (await store.getProcessedEventByWorkflowId(event.event_id))?.status,
    ).toBe("start_pending");
    expect(created).toEqual([]);

    const retry = await handleWebhook(await signedWebhookRequest(event), env, store);
    expect(retry.status).toBe(200);
    expect(retry.headers.get("x-ldw-intake-status")).toBe("accepted");
    expect(created).toEqual(["evt_synth_001"]);
    expect(
      (await store.getProcessedEventByWorkflowId(event.event_id))?.status,
    ).toBe("started");

    const replay = await handleWebhook(await signedWebhookRequest(event), env, store);
    expect(replay.headers.get("x-ldw-intake-status")).toBe("duplicate-ignored");
    expect(created).toEqual(["evt_synth_001"]);
  });

  it("correlates a lost create response when the instance already exists", async () => {
    const store = new InMemoryWorkflowStore();
    let attempts = 0;
    const gets: string[] = [];
    const env = fakeEnv({
      async create(options) {
        attempts += 1;
        if (attempts === 1) {
          throw new Error("network lost after create");
        }
        throw new Error("workflow instance already exists");
      },
      async get(id: string) {
        gets.push(id);
        return {
          async sendEvent() {},
        };
      },
    });
    const event = sampleEvent();
    const first = await handleWebhook(await signedWebhookRequest(event), env, store);
    expect(first.status).toBe(500);
    expect(
      (await store.getProcessedEventByWorkflowId(event.event_id))?.status,
    ).toBe("start_pending");

    const retry = await handleWebhook(await signedWebhookRequest(event), env, store);
    expect(gets).toEqual(["evt_synth_001"]);
    expect(retry.status).toBe(200);
    expect(retry.headers.get("x-ldw-intake-status")).toBe("accepted");
    expect(
      (await store.getProcessedEventByWorkflowId(event.event_id))?.status,
    ).toBe("started");
    expect(attempts).toBe(2);
  });

  it("does not consume an approval when the stored token hash does not match", async () => {
    const store = new InMemoryWorkflowStore();
    const env = fakeEnv({
      async create(options) {
        return { id: options.id };
      },
      async get() {
        throw new Error("get should not run before token validation");
      },
    });
    const pair = await createApprovalTokenPair({
      secret: TEST_APPROVAL_SECRET,
      workflowId: "evt_synth_001",
    });
    await store.insertApprovalRequest({
      approval_id: pair.approval_id,
      workflow_id: "evt_synth_001",
      event_id: "evt_synth_001",
      approve_token_hash: "not-the-presented-token",
      reject_token_hash: "also-not-the-presented-token",
      status: "pending",
      expires_at: pair.expires_at,
      consumed_at: null,
      decision: null,
      created_at: new Date().toISOString(),
    });

    const response = await handleApproval(
      new Request("https://example.invalid/approvals/token", { method: "POST" }),
      env,
      pair.approve_token,
      store,
    );
    expect(response.status).toBe(401);
    expect((await store.getApprovalRequest(pair.approval_id))?.status).toBe("pending");
  });

  it("keeps the original approval retryable when workflow delivery fails", async () => {
    const store = new InMemoryWorkflowStore();
    const sent: unknown[] = [];
    let deliveries = 0;
    const env = fakeEnv({
      async create(options) {
        return { id: options.id };
      },
      async get() {
        return {
          async sendEvent(event) {
            deliveries += 1;
            if (deliveries === 1) {
              throw new Error("sendEvent failed");
            }
            sent.push(event);
          },
        };
      },
    });
    const pair = await createApprovalTokenPair({
      secret: TEST_APPROVAL_SECRET,
      workflowId: "evt_synth_001",
    });
    await store.insertApprovalRequest({
      approval_id: pair.approval_id,
      workflow_id: "evt_synth_001",
      event_id: "evt_synth_001",
      approve_token_hash: await hashApprovalToken(pair.approve_token),
      reject_token_hash: await hashApprovalToken(pair.reject_token),
      status: "pending",
      expires_at: pair.expires_at,
      consumed_at: null,
      decision: null,
      created_at: new Date().toISOString(),
    });

    const first = await handleApproval(
      new Request("https://example.invalid/approvals/token", { method: "POST" }),
      env,
      pair.approve_token,
      store,
    );
    expect(first.status).toBe(503);
    expect(await first.json()).toEqual({ error: "approval_delivery_failed" });
    expect((await store.getApprovalRequest(pair.approval_id))?.status).toBe(
      "dispatch_unknown",
    );
    expect(sent).toHaveLength(0);

    const opposite = await handleApproval(
      new Request("https://example.invalid/approvals/token", { method: "POST" }),
      env,
      pair.reject_token,
      store,
    );
    expect(opposite.status).toBe(409);

    const retry = await handleApproval(
      new Request("https://example.invalid/approvals/token", { method: "POST" }),
      env,
      pair.approve_token,
      store,
    );
    // dispatch_unknown may already have been delivered: no blind resend without an application receipt.
    expect(retry.status).toBe(503);
    expect(deliveries).toBe(1);
    expect(sent).toHaveLength(0);
    expect((await store.getApprovalRequest(pair.approval_id))?.status).toBe("dispatch_unknown");

    const replay = await handleApproval(
      new Request("https://example.invalid/approvals/token", { method: "POST" }),
      env,
      pair.approve_token,
      store,
    );
    // Same-decision replay while dispatch_unknown: still unconfirmed, no resend.
    expect(replay.status).toBe(503);
    expect(deliveries).toBe(1);
    expect(sent).toHaveLength(0);
  });

  it("reconciles an accepted approval when the receipt already shows application", async () => {
    const store = new InMemoryWorkflowStore();
    const sent: unknown[] = [];
    const env = fakeEnv({
      async create(options) {
        return { id: options.id };
      },
      async get() {
        return {
          async sendEvent(event) {
            sent.push(event);
          },
        };
      },
    });
    const pair = await createApprovalTokenPair({
      secret: TEST_APPROVAL_SECRET,
      workflowId: "evt_synth_001",
    });
    await store.insertApprovalRequest({
      approval_id: pair.approval_id,
      workflow_id: "evt_synth_001",
      event_id: "evt_synth_001",
      approve_token_hash: await hashApprovalToken(pair.approve_token),
      reject_token_hash: await hashApprovalToken(pair.reject_token),
      status: "dispatch_unknown",
      expires_at: pair.expires_at,
      consumed_at: new Date().toISOString(),
      decision: "approved",
      created_at: new Date().toISOString(),
    });
    await store.upsertReceipt({
      receipt_id: "rcpt_evt_synth_001",
      workflow_id: "evt_synth_001",
      event_id: "evt_synth_001",
      status: "COMPLETED",
      formaloo_record_id: "row_1",
      readback_verified: true,
      ambiguous_hold_reason: null,
      completed_at: new Date().toISOString(),
      normalized_payload_json: null,
      expected_fields_json: null,
      created_at: new Date().toISOString(),
    });

    const response = await handleApproval(
      new Request("https://example.invalid/approvals/token", { method: "POST" }),
      env,
      pair.approve_token,
      store,
    );
    expect(response.status).toBe(200);
    expect(sent).toHaveLength(0);
    expect((await store.getApprovalRequest(pair.approval_id))?.status).toBe("applied");
  });

  it("reports non-secret health and schema status", async () => {
    const store = new InMemoryWorkflowStore();
    const env = fakeEnv(unusedWorkflow());
    const response = await handleHealth(env, store);
    const body = (await response.json()) as { ok: boolean; service: string };
    expect(response.status).toBe(200);
    expect(body.ok).toBe(true);
    expect(body.service).toBe("ldw-durable-workflows");
  });

  it("runs scheduled reconciliation without live HTTP", async () => {
    const store = new InMemoryWorkflowStore();
    const formaloo = new MemoryFormalooClient();
    const env = fakeEnv(unusedWorkflow());
    await handleScheduled(env, store, formaloo);
    expect(store.listReconciliationRuns()).toHaveLength(1);
  });
});
