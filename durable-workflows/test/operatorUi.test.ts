import { describe, expect, it } from "vitest";
import { InMemoryWorkflowStore } from "../src/adapters/inMemoryStore.js";
import { MemoryFormalooClient } from "../src/adapters/memoryFormaloo.js";
import { handleAppFetch } from "../src/httpApp.js";
import type { Env } from "../src/handlers.js";
import {
  TEST_APPROVAL_SECRET,
  TEST_FORMALOO_WEBHOOK_SECRET,
  TEST_WEBHOOK_SECRET,
} from "./helpers.js";

function env(overrides: Partial<Env> = {}): Env {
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
    CF_ACCESS_ALLOWED_EMAILS: "eddie@example.invalid",
    ...overrides,
  };
}

describe("operator inspection UI", () => {
  it("returns 401 when unauthenticated and 200 when authorized", async () => {
    const store = new InMemoryWorkflowStore();
    await store.upsertWorkflowRun({
      run_id: "run_<script>alert(1)</script>",
      workflow_kind: "proposal",
      status: "waiting",
      idempotency_key: "proposal:eng:<xss>",
      opportunity_ref: "scope",
      engagement_ref: "eng",
      payload_json: "{}",
      result_json: null,
      created_at: "2026-12-25T00:00:00.000Z",
      updated_at: "2026-12-25T00:00:00.000Z",
      completed_at: null,
    });

    const denied = await handleAppFetch(
      new Request("https://example.invalid/admin/ui"),
      env(),
      store,
      new MemoryFormalooClient(),
    );
    expect(denied.status).toBe(401);

    const allowed = await handleAppFetch(
      new Request("https://example.invalid/admin/ui", {
        headers: { authorization: "Bearer admin-test-token" },
      }),
      env(),
      store,
      new MemoryFormalooClient(),
    );
    const html = await allowed.text();
    expect(allowed.status).toBe(200);
    expect(html).toContain("Operator inspection");
    expect(html).toContain("proposal:eng:&lt;xss&gt;");
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).not.toContain(TEST_APPROVAL_SECRET);
    expect(html).not.toContain("admin-test-token");
  });

  it("returns 403 for a Cloudflare Access email outside the allowlist", async () => {
    const store = new InMemoryWorkflowStore();
    const forbidden = await handleAppFetch(
      new Request("https://example.invalid/admin/ui", {
        headers: {
          "cf-access-authenticated-user-email": "other@example.invalid",
          "cf-access-jwt-assertion": "header.payload.sig",
        },
      }),
      env(),
      store,
      new MemoryFormalooClient(),
    );
    expect(forbidden.status).toBe(403);

    const allowed = await handleAppFetch(
      new Request("https://example.invalid/admin/ui?format=json", {
        headers: {
          "cf-access-authenticated-user-email": "eddie@example.invalid",
          "cf-access-jwt-assertion": "header.payload.sig",
        },
      }),
      env(),
      store,
      new MemoryFormalooClient(),
    );
    expect(allowed.status).toBe(200);
    const body = (await allowed.json()) as { runs: unknown[] };
    expect(Array.isArray(body.runs)).toBe(true);
  });
});
