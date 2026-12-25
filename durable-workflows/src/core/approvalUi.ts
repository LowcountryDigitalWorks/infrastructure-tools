import { hmacSha256Hex, timingSafeEqualHex } from "./crypto.js";
import { isApprovalAwaitingDelivery } from "./approvalDelivery.js";
import { verifyApprovalToken } from "./approvals.js";
import type { WorkflowStore } from "./types.js";

export const APPROVAL_CSP =
  "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

export const APPROVAL_CSS = `body{font-family:system-ui,sans-serif;margin:0;background:#f4f1ea;color:#1d1a16}
main{max-width:64rem;margin:1.5rem auto;padding:1rem 1.25rem;background:#fff;border:1px solid #d7d0c4}
table{width:100%;border-collapse:collapse}
th,td{border:1px solid #d7d0c4;padding:.4rem;text-align:left;vertical-align:top}
h1{font-size:1.35rem;margin:0 0 1rem}
dl{display:grid;grid-template-columns:9rem 1fr;gap:.4rem .75rem}
dt{font-weight:600}
dd{margin:0;word-break:break-all}
.actions{display:flex;gap:.75rem;margin-top:1.25rem}
button{min-height:2.75rem;padding:.6rem 1rem;font-size:1rem;border:1px solid #1d1a16;background:#1d1a16;color:#fff}
button.reject{background:#fff;color:#1d1a16}
`;

export function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export async function approvalCsrfToken(
  secret: string,
  approvalToken: string,
): Promise<string> {
  return hmacSha256Hex(secret, `${approvalToken}:csrf`);
}

export async function verifyApprovalCsrf(
  secret: string,
  approvalToken: string,
  provided: string | null,
): Promise<boolean> {
  if (!provided) {
    return false;
  }
  const expected = await approvalCsrfToken(secret, approvalToken);
  return timingSafeEqualHex(provided, expected);
}

function htmlResponse(body: string, status = 200): Response {
  return new Response(body, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "content-security-policy": APPROVAL_CSP,
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "cache-control": "no-store",
    },
  });
}

export function cssResponse(): Response {
  return new Response(APPROVAL_CSS, {
    status: 200,
    headers: {
      "content-type": "text/css; charset=utf-8",
      "content-security-policy": APPROVAL_CSP,
      "cache-control": "no-store",
    },
  });
}

export async function renderApprovalReview(input: {
  token: string;
  secret: string;
  store: WorkflowStore;
  formId: string;
}): Promise<Response> {
  const verified = await verifyApprovalToken(input.secret, input.token);
  if (!verified.ok) {
    return htmlResponse(
      `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/static/app.css"><title>Approval unavailable</title></head><body><main><h1>Approval unavailable</h1><p>${escapeHtml(verified.reason)}</p></main></body></html>`,
      401,
    );
  }

  const stored = await input.store.getApprovalRequest(verified.payload.approval_id);
  const retrySameDecision =
    stored !== null &&
    isApprovalAwaitingDelivery(stored.status) &&
    stored.decision === verified.payload.decision;
  if (!stored || (stored.status !== "pending" && !retrySameDecision)) {
    return htmlResponse(
      `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/static/app.css"><title>Approval unavailable</title></head><body><main><h1>Approval unavailable</h1><p>This approval is missing or already used.</p></main></body></html>`,
      stored ? 409 : 404,
    );
  }

  const receipt = await input.store.getReceiptByWorkflowId(
    verified.payload.workflow_id,
  );
  const processed = await input.store.getProcessedEvent(verified.payload.workflow_id);
  const csrf = await approvalCsrfToken(input.secret, input.token);
  const operationKey = receipt?.expected_fields_json
    ? extractOperationKey(receipt.expected_fields_json)
    : "pending";
  const digest = processed?.payload_sha256 ?? "unavailable";
  const stage = receipt?.status ?? "AWAITING_APPROVAL";

  const body = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <link rel="stylesheet" href="/static/app.css">
  <title>LDW approval review</title>
</head>
<body>
  <main>
    <h1>Review intake approval</h1>
    <dl>
      <dt>Operation key</dt><dd>${escapeHtml(operationKey)}</dd>
      <dt>Payload SHA-256</dt><dd>${escapeHtml(digest)}</dd>
      <dt>Target form</dt><dd>${escapeHtml(input.formId)}</dd>
      <dt>Target stage</dt><dd>${escapeHtml(stage)}</dd>
      <dt>Decision</dt><dd>${escapeHtml(verified.payload.decision)}</dd>
      <dt>Expires</dt><dd>${escapeHtml(stored.expires_at)}</dd>
    </dl>
    <form method="post" action="/approvals/${encodeURIComponent(input.token)}">
      <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
      <div class="actions">
        <button type="submit">Confirm ${escapeHtml(verified.payload.decision)}</button>
      </div>
    </form>
  </main>
</body>
</html>`;
  return htmlResponse(body);
}

function extractOperationKey(expectedFieldsJson: string): string {
  try {
    const parsed = JSON.parse(expectedFieldsJson) as Record<string, unknown>;
    if (typeof parsed.Shq0yQ48 === "string") {
      return parsed.Shq0yQ48;
    }
    if (typeof parsed.operation_ref === "string") {
      return parsed.operation_ref;
    }
  } catch {
    return "unavailable";
  }
  return "unavailable";
}

export function readBearerToken(request: Request): string | null {
  const header = request.headers.get("authorization");
  if (!header) {
    return null;
  }
  const match = header.match(/^Bearer\s+(.+)$/i);
  return match?.[1] ?? null;
}

export type AdminAuthResult = "authorized" | "unauthorized" | "forbidden";

export function readCloudflareAccessEmail(request: Request): string | null {
  const email = request.headers.get("cf-access-authenticated-user-email");
  if (!email) {
    return null;
  }
  const trimmed = email.trim().toLowerCase();
  return trimmed.length > 0 ? trimmed : null;
}

export function parseAllowedAccessEmails(
  raw: string | null | undefined,
): string[] {
  if (!raw) {
    return [];
  }
  return raw
    .split(",")
    .map((value) => value.trim().toLowerCase())
    .filter((value) => value.length > 0);
}

export async function authorizeAdmin(
  request: Request,
  expected: string | null | undefined,
): Promise<boolean> {
  const result = await authorizeAdminAccess(request, {
    bearerToken: expected,
  });
  return result === "authorized";
}

export async function authorizeAdminAccess(
  request: Request,
  input: {
    bearerToken?: string | null | undefined;
    accessAllowedEmails?: string | null | undefined;
  },
): Promise<AdminAuthResult> {
  const expected = input.bearerToken;
  const provided = readBearerToken(request);
  if (expected && provided) {
    const left = await hmacSha256Hex("admin-compare", provided);
    const right = await hmacSha256Hex("admin-compare", expected);
    if (timingSafeEqualHex(left, right)) {
      return "authorized";
    }
  }

  const allowed = parseAllowedAccessEmails(input.accessAllowedEmails);
  const accessEmail = readCloudflareAccessEmail(request);
  const assertion = request.headers.get("cf-access-jwt-assertion");
  if (allowed.length > 0 && accessEmail && assertion && assertion.trim()) {
    return allowed.includes(accessEmail) ? "authorized" : "forbidden";
  }

  return "unauthorized";
}
