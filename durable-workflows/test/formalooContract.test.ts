import { describe, expect, it } from "vitest";
import { FormalooHttpClient } from "../src/adapters/formalooHttp.js";
import { verifyFormalooWebhookToken } from "../src/core/formalooWebhook.js";
import { decideLifecycleTransition } from "../src/core/lifecycle.js";
import {
  deriveOperationKey,
  isOperationKey,
} from "../src/core/operationKey.js";
import { TEST_FORMALOO_WEBHOOK_SECRET } from "./helpers.js";

describe("Formaloo live contract", () => {
  it("compares X-Formaloo-Token in constant time and fails closed", async () => {
    expect(
      await verifyFormalooWebhookToken(
        TEST_FORMALOO_WEBHOOK_SECRET,
        TEST_FORMALOO_WEBHOOK_SECRET,
      ),
    ).toEqual({ ok: true });
    expect(await verifyFormalooWebhookToken(null, TEST_FORMALOO_WEBHOOK_SECRET)).toEqual({
      ok: false,
      reason: "missing_token",
    });
    expect(
      await verifyFormalooWebhookToken("nope", TEST_FORMALOO_WEBHOOK_SECRET),
    ).toEqual({ ok: false, reason: "invalid_token" });
  });

  it("derives a 74-character LDW-OP-V1 operation key", async () => {
    const key = await deriveOperationKey({
      workspace: "rznrlPYZ",
      form: "piAiLYG1",
      operationKind: "create",
      logicalIdentity: "op_synth_001",
    });
    expect(key).toHaveLength(74);
    expect(isOperationKey(key)).toBe(true);
    const again = await deriveOperationKey({
      workspace: "rznrlPYZ",
      form: "piAiLYG1",
      operationKind: "create",
      logicalIdentity: "op_synth_001",
    });
    expect(again).toBe(key);
  });

  it("treats lifecycle replay as no-op and stale or cross-scope as HOLD", () => {
    expect(
      decideLifecycleTransition({
        current: "QUALIFIED",
        requested: "QUALIFIED",
        currentScope: "rznrlPYZ/piAiLYG1",
        requestedScope: "rznrlPYZ/piAiLYG1",
        currentRevision: 2,
        requestedRevision: 2,
      }),
    ).toEqual({ action: "noop", reason: "replay" });
    expect(
      decideLifecycleTransition({
        current: "QUALIFIED",
        requested: "PROPOSED",
        currentScope: "rznrlPYZ/piAiLYG1",
        requestedScope: "rznrlPYZ/piAiLYG1",
        currentRevision: 3,
        requestedRevision: 2,
      }),
    ).toEqual({ action: "hold", reason: "stale" });
    expect(
      decideLifecycleTransition({
        current: "LEAD",
        requested: "QUALIFIED",
        currentScope: "rznrlPYZ/piAiLYG1",
        requestedScope: "other/piAiLYG1",
        currentRevision: 1,
        requestedRevision: 2,
      }),
    ).toEqual({ action: "hold", reason: "cross_scope" });
  });

  it("calls the live v3.0 create, read-back, and list endpoints", async () => {
    const calls: string[] = [];
    const client = new FormalooHttpClient({
      baseUrl: "https://api.formaloo.me",
      apiKey: "test-key",
      apiToken: "test-token",
      workspaceId: "rznrlPYZ",
      fetchImpl: async (input, init) => {
        const url = String(input);
        calls.push(`${init?.method ?? "GET"} ${url}`);
        if (url.endsWith("/v3.0/forms/piAiLYG1/rows/") && init?.method === "POST") {
          return new Response(
            JSON.stringify({ data: { row: { slug: "row_live", data: { Shq0yQ48: "KEY" } } } }),
            { status: 201 },
          );
        }
        if (url.endsWith("/v3.0/rows/row_live/")) {
          return new Response(
            JSON.stringify({
              data: { row: { slug: "row_live", data: { Shq0yQ48: "KEY" } } },
            }),
            { status: 200 },
          );
        }
        if (url.endsWith("/v3.0/forms/piAiLYG1/rows/")) {
          return new Response(
            JSON.stringify({
              data: { rows: [{ slug: "row_live", data: { Shq0yQ48: "KEY" } }] },
            }),
            { status: 200 },
          );
        }
        return new Response("{}", { status: 404 });
      },
    });

    const created = await client.createRecord({
      formId: "piAiLYG1",
      fields: { Shq0yQ48: "KEY" },
    });
    expect(created).toEqual({ ok: true, record_id: "row_live" });
    const read = await client.getRecord({ formId: "piAiLYG1", recordId: "row_live" });
    expect(read?.fields.Shq0yQ48).toBe("KEY");
    const listed = await client.listRecords({ formId: "piAiLYG1" });
    expect(listed).toHaveLength(1);
    expect(calls).toEqual([
      "POST https://api.formaloo.me/v3.0/forms/piAiLYG1/rows/",
      "GET https://api.formaloo.me/v3.0/rows/row_live/",
      "GET https://api.formaloo.me/v3.0/forms/piAiLYG1/rows/",
    ]);
  });
});
