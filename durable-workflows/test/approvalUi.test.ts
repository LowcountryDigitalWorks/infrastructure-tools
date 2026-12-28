import { describe, expect, it } from "vitest";
import { InMemoryWorkflowStore } from "../src/adapters/inMemoryStore.js";
import { MemoryFormalooClient } from "../src/adapters/memoryFormaloo.js";
import { createApprovalTokenPair, hashApprovalToken } from "../src/core/approvals.js";
import { approvalCsrfToken } from "../src/core/approvalUi.js";
import { handleAppFetch } from "../src/httpApp.js";
import type { Env } from "../src/handlers.js";
import { TEST_APPROVAL_SECRET, TEST_FORMALOO_WEBHOOK_SECRET, TEST_WEBHOOK_SECRET } from "./helpers.js";

function env(): Env {
  return {
    DB: {
      prepare() {
        throw new Error("unused");
      },
    },
    INTAKE_WORKFLOW: {
      async create(options) {
        return { id: options.id };
      },
      async get() {
        return { async sendEvent() {} };
      },
    },
    WEBHOOK_HMAC_SECRET: TEST_WEBHOOK_SECRET,
    FORMALOO_WEBHOOK_SECRET: TEST_FORMALOO_WEBHOOK_SECRET,
    APPROVAL_HMAC_SECRET: TEST_APPROVAL_SECRET,
    FORMALOO_API_KEY: "k",
    FORMALOO_API_TOKEN: "t",
    FORMALOO_WORKSPACE_ID: "rznrlPYZ",
    FORMALOO_FORM_ID: "piAiLYG1",
    ADMIN_BEARER_TOKEN: "admin-test-token",
  };
}

describe("approval UI and admin views", () => {
  it("renders a strict-CSP review page and escapes untrusted values", async () => {
    const store = new InMemoryWorkflowStore();
    const pair = await createApprovalTokenPair({
      secret: TEST_APPROVAL_SECRET,
      workflowId: "evt_<script>",
    });
    await store.insertApprovalRequest({
      approval_id: pair.approval_id,
      workflow_id: "evt_<script>",
      event_id: "evt_<script>",
      approve_token_hash: await hashApprovalToken(pair.approve_token),
      reject_token_hash: await hashApprovalToken(pair.reject_token),
      status: "pending",
      expires_at: pair.expires_at,
      consumed_at: null,
      decision: null,
      created_at: new Date().toISOString(),
    });
    await store.upsertReceipt({
      receipt_id: "rcpt_xss",
      workflow_id: "evt_<script>",
      event_id: "evt_<script>",
      status: "AWAITING_APPROVAL",
      formaloo_record_id: null,
      readback_verified: false,
      ambiguous_hold_reason: null,
      completed_at: null,
      normalized_payload_json: null,
      expected_fields_json: JSON.stringify({
        Shq0yQ48: "<img src=x onerror=alert(1)>",
      }),
      created_at: new Date().toISOString(),
    });

    const response = await handleAppFetch(
      new Request(
        `https://example.invalid/approvals/review?token=${encodeURIComponent(pair.approve_token)}`,
      ),
      env(),
      store,
      new MemoryFormalooClient(),
    );
    const html = await response.text();
    expect(response.status).toBe(200);
    expect(response.headers.get("content-security-policy")).toBe(
      "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    );
    expect(html).toContain("/static/app.css");
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;img src=x onerror=alert(1)&gt;");
    expect(html).not.toContain(TEST_APPROVAL_SECRET);
  });

  it("rejects approval form posts with a bad CSRF token and replayed approvals", async () => {
    const store = new InMemoryWorkflowStore();
    const pair = await createApprovalTokenPair({
      secret: TEST_APPROVAL_SECRET,
      workflowId: "evt_csrf",
    });
    await store.insertApprovalRequest({
      approval_id: pair.approval_id,
      workflow_id: "evt_csrf",
      event_id: "evt_csrf",
      approve_token_hash: await hashApprovalToken(pair.approve_token),
      reject_token_hash: await hashApprovalToken(pair.reject_token),
      status: "pending",
      expires_at: pair.expires_at,
      consumed_at: null,
      decision: null,
      created_at: new Date().toISOString(),
    });

    const bad = await handleAppFetch(
      new Request(
        `https://example.invalid/approvals/${encodeURIComponent(pair.approve_token)}`,
        {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: "csrf=deadbeef",
        },
      ),
      env(),
      store,
      new MemoryFormalooClient(),
    );
    expect(bad.status).toBe(403);

    const csrf = await approvalCsrfToken(TEST_APPROVAL_SECRET, pair.approve_token);
    const first = await handleAppFetch(
      new Request(
        `https://example.invalid/approvals/${encodeURIComponent(pair.approve_token)}`,
        {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: `csrf=${csrf}`,
        },
      ),
      env(),
      store,
      new MemoryFormalooClient(),
    );
    const replay = await handleAppFetch(
      new Request(
        `https://example.invalid/approvals/${encodeURIComponent(pair.approve_token)}`,
        {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: `csrf=${csrf}`,
        },
      ),
      env(),
      store,
      new MemoryFormalooClient(),
    );
    expect(first.status).toBe(200);
    // Same-decision replay after transport delivery but before an application receipt:
    // delivered, not applied, so the replay is unconfirmed (503) and is not resent.
    expect(replay.status).toBe(503);
    expect((await store.getApprovalRequest(pair.approval_id))?.status).toBe("delivered");
  });

  it("fails closed on admin routes when bearer auth is missing or unset", async () => {
    const store = new InMemoryWorkflowStore();
    const noHeader = await handleAppFetch(
      new Request("https://example.invalid/admin/held"),
      env(),
      store,
      new MemoryFormalooClient(),
    );
    expect(noHeader.status).toBe(401);

    const unset = env();
    delete unset.ADMIN_BEARER_TOKEN;
    const missingSecret = await handleAppFetch(
      new Request("https://example.invalid/admin/reconcile/latest", {
        headers: { authorization: "Bearer anything" },
      }),
      unset,
      store,
      new MemoryFormalooClient(),
    );
    expect(missingSecret.status).toBe(401);

    const ok = await handleAppFetch(
      new Request("https://example.invalid/admin/held", {
        headers: { authorization: "Bearer admin-test-token" },
      }),
      env(),
      store,
      new MemoryFormalooClient(),
    );
    expect(ok.status).toBe(200);
  });
});
