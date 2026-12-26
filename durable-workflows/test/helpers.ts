import { signWebhookBody } from "../src/core/signature.js";
import type { IntakePayload, WorkflowEventContract } from "../src/core/types.js";

export const TEST_WEBHOOK_SECRET = "test-webhook-hmac-secret";
export const TEST_FORMALOO_WEBHOOK_SECRET = "test-formaloo-webhook-secret";
export const TEST_APPROVAL_SECRET = "test-approval-hmac-secret";

export function samplePayload(
  overrides: Partial<IntakePayload> = {},
): IntakePayload {
  return {
    intake_kind: "synthetic",
    client_name: "Ada Lovelace",
    email: "ada@example.invalid",
    project_type: "automation",
    summary: "Synthetic intake for durable workflow tests.",
    operation_ref: "op_synth_001",
    ...overrides,
  };
}

export function sampleEvent(
  overrides: Partial<WorkflowEventContract> = {},
): WorkflowEventContract {
  return {
    event_id: "evt_synth_001",
    idempotency_key: "idem_synth_001",
    source: "formaloo",
    workspace_id: "rznrlPYZ",
    form_id: "piAiLYG1",
    revision: 1,
    payload: samplePayload(),
    received_at: "2026-12-24T09:00:00.000Z",
    ...overrides,
  };
}

export async function signedWebhookRequest(
  body: unknown,
  options: {
    secret?: string;
    timestamp?: number;
    url?: string;
  } = {},
): Promise<Request> {
  const rawBody = JSON.stringify(body);
  const timestamp = options.timestamp ?? Math.floor(Date.now() / 1000);
  const signed = await signWebhookBody(
    options.secret ?? TEST_WEBHOOK_SECRET,
    rawBody,
    timestamp,
  );
  return new Request(options.url ?? "https://example.invalid/webhooks/formaloo", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-ldw-timestamp": signed.timestamp,
      "x-ldw-signature": signed.signature,
    },
    body: rawBody,
  });
}

export function formalooWebhookRequest(
  body: unknown,
  token: string | null = TEST_FORMALOO_WEBHOOK_SECRET,
): Request {
  const headers: Record<string, string> = {
    "content-type": "application/json",
  };
  if (token !== null) {
    headers["x-formaloo-token"] = token;
  }
  return new Request("https://example.invalid/webhooks/formaloo", {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
}
