import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { MemoryFormalooClient } from "../src/adapters/memoryFormaloo.js";
import { openSqliteStore } from "../src/adapters/sqliteStore.js";
import { reconcileD1AgainstFormaloo } from "../src/core/reconcile.js";
import { startLocalServer } from "../src/localServer.js";
import {
  TEST_APPROVAL_SECRET,
  TEST_FORMALOO_WEBHOOK_SECRET,
  TEST_WEBHOOK_SECRET,
  sampleEvent,
  signedWebhookRequest,
} from "./helpers.js";

async function waitFor<T>(
  fn: () => Promise<T | null | undefined> | T | null | undefined,
  timeoutMs = 2000,
): Promise<T> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const value = await fn();
    if (value) {
      return value;
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error("timeout");
}

describe("local Node + SQLite server", () => {
  it("runs webhook ingress, reservation, approval, read-back, and reconciliation over HTTP", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ldw-dw-"));
    const store = openSqliteStore(join(dir, "local.sqlite"));
    const formaloo = new MemoryFormalooClient();
    const server = await startLocalServer({
      host: "127.0.0.1",
      port: 0,
      store,
      formaloo,
      env: {
        WEBHOOK_HMAC_SECRET: TEST_WEBHOOK_SECRET,
        FORMALOO_WEBHOOK_SECRET: TEST_FORMALOO_WEBHOOK_SECRET,
        APPROVAL_HMAC_SECRET: TEST_APPROVAL_SECRET,
        ADMIN_BEARER_TOKEN: "admin-local",
        FORMALOO_WORKSPACE_ID: "rznrlPYZ",
        FORMALOO_FORM_ID: "piAiLYG1",
      },
    });

    try {
      const event = sampleEvent({ event_id: "evt_local_001", idempotency_key: "idem_local_001" });
      const signed = await signedWebhookRequest(event, {
        url: `${server.url}/webhooks/formaloo`,
      });
      const accepted = await fetch(signed);
      expect(accepted.status).toBe(200);
      expect(await accepted.text()).toBe("");

      const tokens = await waitFor(() =>
        server.engine.getIssuedApprovals(event.event_id),
      );
      const review = await fetch(
        `${server.url}/approvals/review?token=${encodeURIComponent(tokens.approve_token)}`,
      );
      expect(review.status).toBe(200);
      expect(review.headers.get("content-security-policy")).toContain(
        "default-src 'none'",
      );

      const approved = await fetch(
        `${server.url}/approvals/${encodeURIComponent(tokens.approve_token)}`,
        { method: "POST" },
      );
      expect(approved.status).toBe(200);

      const receipt = await waitFor(() =>
        store.getReceiptByWorkflowId(event.event_id).then((row) =>
          row && row.status === "COMPLETED" ? row : null,
        ),
      );
      expect(receipt.readback_verified).toBe(true);
      expect(formaloo.createCalls).toBe(1);
      const dispatch = await store.getDispatch(
        String(
          JSON.parse(receipt.expected_fields_json ?? "{}").Shq0yQ48 ?? "",
        ),
      );
      expect(dispatch?.status).toBe("VERIFIED");

      const report = await reconcileD1AgainstFormaloo(
        { store, formaloo },
        "piAiLYG1",
      );
      expect(report.checked_receipts).toBeGreaterThan(0);
      expect(report.missing_records).toEqual([]);

      const latest = await fetch(`${server.url}/admin/reconcile/latest`, {
        headers: { authorization: "Bearer admin-local" },
      });
      expect(latest.status).toBe(200);
    } finally {
      await server.close();
    }
  });
});
