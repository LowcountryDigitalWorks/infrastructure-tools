import { describe, expect, it } from "vitest";
import { FormalooHttpClient } from "../src/adapters/formalooHttp.js";
import { InMemoryWorkflowStore } from "../src/adapters/inMemoryStore.js";
import { MemoryFormalooClient } from "../src/adapters/memoryFormaloo.js";
import { writeAndVerifyFormalooRecord } from "../src/core/formalooGatekeeper.js";
import {
  parseFormalooWebhookPayload,
  renderedAliasValue,
} from "../src/core/formalooWebhook.js";
import {
  mapFormalooWebhookToEvent,
  validateAndNormalizeIntake,
} from "../src/core/intake.js";
import {
  LAB_OPERATION_FIELD_ALIAS,
  LAB_OPERATION_FIELD_SLUG,
  deriveOperationKey,
  isOperationKey,
} from "../src/core/operationKey.js";
import {
  APPROVAL_EVENT_TYPE,
  LAB_FORM_ID,
  LAB_WORKSPACE_ID,
  REGISTRY_DRAFT_APPROVAL_EVENT_ALIAS,
} from "../src/core/workflowContract.js";
import { handleWebhook, type Env, type WorkflowBindingLike } from "../src/handlers.js";
import {
  PIAILYG1_OPERATION_REF,
  PIAILYG1_RECEIVED_AT,
  PIAILYG1_ROW_SLUG,
  PIAILYG1_SCHEMA,
  piAiLYG1FormSubmitWebhook,
  piAiLYG1RowPaymentWebhook,
  piAiLYG1RowUpdateWebhook,
  piAiLYG1V3CreateResponse,
  piAiLYG1V3RowResponse,
} from "./fixtures/piAiLYG1Schema.js";
import {
  TEST_APPROVAL_SECRET,
  TEST_FORMALOO_WEBHOOK_SECRET,
  TEST_WEBHOOK_SECRET,
  formalooWebhookRequest,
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
    FORMALOO_WORKSPACE_ID: LAB_WORKSPACE_ID,
    FORMALOO_FORM_ID: LAB_FORM_ID,
  };
}

describe("piAiLYG1 schema contract", () => {
  it("pins LDW LAB workspace, form, and admin-only unique Shq0yQ48", () => {
    expect(PIAILYG1_SCHEMA.workspace_id).toBe("rznrlPYZ");
    expect(PIAILYG1_SCHEMA.form_id).toBe("piAiLYG1");
    expect(PIAILYG1_SCHEMA.api_version).toBe("v3.0");
    const field = PIAILYG1_SCHEMA.fields[LAB_OPERATION_FIELD_SLUG];
    expect(field.slug).toBe("Shq0yQ48");
    expect(field.alias).toBe("operation_ref");
    expect(field.admin_only).toBe(true);
    expect(field.unique).toBe(true);
    expect(field.required).toBe(false);
    expect(APPROVAL_EVENT_TYPE).toBe("eddie-approval");
    expect(APPROVAL_EVENT_TYPE).not.toBe(REGISTRY_DRAFT_APPROVAL_EVENT_ALIAS);
  });

  it("parses exact Formaloo v3.0 form_submit, row_update, and row_payment payloads", () => {
    const submit = parseFormalooWebhookPayload(piAiLYG1FormSubmitWebhook());
    expect(submit?.event_type).toBe("form_submit");
    expect(submit?.slug).toBe(PIAILYG1_ROW_SLUG);
    expect(submit?.data[LAB_OPERATION_FIELD_SLUG]).toBe(PIAILYG1_OPERATION_REF);
    expect(
      renderedAliasValue(submit?.rendered_data ?? [], LAB_OPERATION_FIELD_ALIAS),
    ).toBe(PIAILYG1_OPERATION_REF);

    const update = parseFormalooWebhookPayload(piAiLYG1RowUpdateWebhook());
    expect(update?.event_type).toBe("row_update");
    expect(update?.data[LAB_OPERATION_FIELD_SLUG]).toBe(PIAILYG1_OPERATION_REF);

    const payment = parseFormalooWebhookPayload(piAiLYG1RowPaymentWebhook());
    expect(payment?.event_type).toBe("row_payment");

    expect(
      parseFormalooWebhookPayload({
        event_type: "form_deleted",
        slug: PIAILYG1_ROW_SLUG,
      }),
    ).toBeNull();
  });

  it("maps and validates the pinned webhook into the LDW intake contract", async () => {
    const body = piAiLYG1FormSubmitWebhook();
    const mapped = await mapFormalooWebhookToEvent(body, {
      workspace_id: LAB_WORKSPACE_ID,
      form_id: LAB_FORM_ID,
      received_at: PIAILYG1_RECEIVED_AT,
    });
    expect(mapped?.workspace_id).toBe(LAB_WORKSPACE_ID);
    expect(mapped?.form_id).toBe(LAB_FORM_ID);
    expect(mapped?.source).toBe("formaloo");
    expect(mapped?.revision).toBe(1);

    const result = await validateAndNormalizeIntake(
      JSON.stringify(body),
      PIAILYG1_RECEIVED_AT,
      {
        workspace_id: LAB_WORKSPACE_ID,
        form_id: LAB_FORM_ID,
        received_at: PIAILYG1_RECEIVED_AT,
      },
    );
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.normalized.operation_ref).toBe(PIAILYG1_OPERATION_REF);
      expect(result.normalized.email).toBe("ada@example.invalid");
      expect(result.event.form_id).toBe("piAiLYG1");
    }
  });

  it("ingests a token webhook only after v3.0 row read-back and dedupes replay", async () => {
    const store = new InMemoryWorkflowStore();
    const formaloo = new MemoryFormalooClient();
    formaloo.records.set(PIAILYG1_ROW_SLUG, {
      id: PIAILYG1_ROW_SLUG,
      form_id: LAB_FORM_ID,
      fields: { [LAB_OPERATION_FIELD_SLUG]: PIAILYG1_OPERATION_REF },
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

    const missingReadback = await handleWebhook(
      formalooWebhookRequest(piAiLYG1FormSubmitWebhook()),
      env,
      store,
      new MemoryFormalooClient(),
    );
    expect(missingReadback.status).toBe(500);

    const first = await handleWebhook(
      formalooWebhookRequest(piAiLYG1FormSubmitWebhook()),
      env,
      store,
      formaloo,
    );
    const replay = await handleWebhook(
      formalooWebhookRequest(piAiLYG1FormSubmitWebhook()),
      env,
      store,
      formaloo,
    );
    expect(first.status).toBe(200);
    expect(await first.text()).toBe("");
    expect(first.headers.get("x-ldw-intake-status")).toBe("accepted");
    expect(replay.headers.get("x-ldw-intake-status")).toBe("duplicate-ignored");
    expect(created).toHaveLength(1);
    expect(formaloo.getCalls).toBeGreaterThan(0);
  });

  it("does not treat a reused Formaloo event_id as a duplicate across row_update", async () => {
    const store = new InMemoryWorkflowStore();
    const formaloo = new MemoryFormalooClient();
    formaloo.records.set(PIAILYG1_ROW_SLUG, {
      id: PIAILYG1_ROW_SLUG,
      form_id: LAB_FORM_ID,
      fields: { [LAB_OPERATION_FIELD_SLUG]: PIAILYG1_OPERATION_REF },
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
    const submit = await handleWebhook(
      formalooWebhookRequest(piAiLYG1FormSubmitWebhook()),
      env,
      store,
      formaloo,
    );
    const update = await handleWebhook(
      formalooWebhookRequest(piAiLYG1RowUpdateWebhook()),
      env,
      store,
      formaloo,
    );
    expect(submit.headers.get("x-ldw-intake-status")).toBe("accepted");
    expect(update.headers.get("x-ldw-intake-status")).toBe("accepted");
    expect(created).toHaveLength(2);
  });

  it("enforces the write gatekeeper against Formaloo v3.0 create and read-back shapes", async () => {
    const calls: string[] = [];
    const operationKey = await deriveOperationKey({
      workspace: LAB_WORKSPACE_ID,
      form: LAB_FORM_ID,
      operationKind: "create",
      logicalIdentity: PIAILYG1_OPERATION_REF,
    });
    expect(isOperationKey(operationKey)).toBe(true);

    const client = new FormalooHttpClient({
      baseUrl: "https://api.formaloo.me",
      apiKey: "test-key",
      apiToken: "test-token",
      workspaceId: LAB_WORKSPACE_ID,
      fetchImpl: async (input, init) => {
        const url = String(input);
        calls.push(`${init?.method ?? "GET"} ${url}`);
        if (
          url.endsWith(`/v3.0/forms/${LAB_FORM_ID}/rows/`) &&
          init?.method === "POST"
        ) {
          const body = JSON.parse(String(init.body)) as Record<string, unknown>;
          expect(body[LAB_OPERATION_FIELD_SLUG]).toBe(operationKey);
          expect(body[LAB_OPERATION_FIELD_ALIAS]).toBe(operationKey);
          return new Response(
            JSON.stringify(
              piAiLYG1V3CreateResponse({
                [LAB_OPERATION_FIELD_SLUG]: operationKey,
                [LAB_OPERATION_FIELD_ALIAS]: operationKey,
                client_name: "Ada Lovelace",
                email: "ada@example.invalid",
                summary: "Pinned piAiLYG1 schema-contract intake.",
              }),
            ),
            { status: 201 },
          );
        }
        if (url.endsWith(`/v3.0/rows/${PIAILYG1_ROW_SLUG}/`)) {
          return new Response(
            JSON.stringify(
              piAiLYG1V3RowResponse({
                [LAB_OPERATION_FIELD_SLUG]: operationKey,
                [LAB_OPERATION_FIELD_ALIAS]: operationKey,
                client_name: "Ada Lovelace",
                email: "ada@example.invalid",
                summary: "Pinned piAiLYG1 schema-contract intake.",
              }),
            ),
            { status: 200 },
          );
        }
        return new Response("{}", { status: 404 });
      },
    });

    const store = new InMemoryWorkflowStore();
    const verified = await writeAndVerifyFormalooRecord(
      { client, store },
      {
        operation: "create",
        workspaceId: LAB_WORKSPACE_ID,
        formId: LAB_FORM_ID,
        logicalIdentity: PIAILYG1_OPERATION_REF,
        fields: {
          client_name: "Ada Lovelace",
          email: "ada@example.invalid",
          summary: "Pinned piAiLYG1 schema-contract intake.",
          [LAB_OPERATION_FIELD_ALIAS]: PIAILYG1_OPERATION_REF,
        },
      },
    );
    expect(verified.status).toBe("VERIFIED");
    if (verified.status === "VERIFIED") {
      expect(verified.formaloo_record_id).toBe(PIAILYG1_ROW_SLUG);
      expect(verified.record.fields[LAB_OPERATION_FIELD_SLUG]).toBe(operationKey);
    }
    expect(calls).toEqual([
      `POST https://api.formaloo.me/v3.0/forms/${LAB_FORM_ID}/rows/`,
      `GET https://api.formaloo.me/v3.0/rows/${PIAILYG1_ROW_SLUG}/`,
    ]);

    const replay = await writeAndVerifyFormalooRecord(
      { client, store },
      {
        operation: "create",
        workspaceId: LAB_WORKSPACE_ID,
        formId: LAB_FORM_ID,
        logicalIdentity: PIAILYG1_OPERATION_REF,
        fields: {
          client_name: "Ada Lovelace",
          email: "ada@example.invalid",
          summary: "Pinned piAiLYG1 schema-contract intake.",
        },
      },
    );
    expect(replay.status).toBe("VERIFIED");
  });

  it("holds when the unique admin-only operation field is missing", async () => {
    const store = new InMemoryWorkflowStore();
    const client = new MemoryFormalooClient();
    const held = await writeAndVerifyFormalooRecord(
      { client, store },
      {
        operation: "create",
        workspaceId: LAB_WORKSPACE_ID,
        formId: LAB_FORM_ID,
        fields: {
          client_name: "Ada Lovelace",
          email: "ada@example.invalid",
        },
      },
    );
    expect(held.status).toBe("HELD");
    if (held.status === "HELD") {
      expect(held.ambiguous_hold_reason).toBe("missing_operation_ref");
    }
    expect(client.createCalls).toBe(0);
  });
});
