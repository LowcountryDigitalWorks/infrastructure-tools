import {
  base64UrlToUtf8,
  hmacSha256Hex,
  randomId,
  sha256Hex,
  timingSafeEqualHex,
  utf8ToBase64Url,
} from "./crypto.js";
import type { ApprovalDecision } from "./types.js";

export const APPROVAL_TOKEN_VERSION = "v1";
export const DEFAULT_APPROVAL_TTL_SECONDS = 30 * 24 * 60 * 60;

export interface ApprovalTokenPayload {
  approval_id: string;
  workflow_id: string;
  decision: ApprovalDecision;
  exp: number;
  nonce: string;
}

export type ApprovalVerifyFailure =
  | "missing_secret"
  | "malformed_token"
  | "invalid_signature"
  | "expired"
  | "invalid_payload";

export type ApprovalVerifyResult =
  | { ok: true; payload: ApprovalTokenPayload }
  | { ok: false; reason: ApprovalVerifyFailure };

function isDecision(value: unknown): value is ApprovalDecision {
  return value === "approved" || value === "rejected";
}

function parsePayload(raw: string): ApprovalTokenPayload | null {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (typeof parsed !== "object" || parsed === null) {
      return null;
    }
    const record = parsed as Record<string, unknown>;
    if (
      typeof record.approval_id !== "string" ||
      typeof record.workflow_id !== "string" ||
      !isDecision(record.decision) ||
      typeof record.exp !== "number" ||
      !Number.isInteger(record.exp) ||
      typeof record.nonce !== "string"
    ) {
      return null;
    }
    return {
      approval_id: record.approval_id,
      workflow_id: record.workflow_id,
      decision: record.decision,
      exp: record.exp,
      nonce: record.nonce,
    };
  } catch {
    return null;
  }
}

export async function signApprovalToken(
  secret: string,
  payload: ApprovalTokenPayload,
): Promise<string> {
  const body = utf8ToBase64Url(JSON.stringify(payload));
  const signature = await hmacSha256Hex(
    secret,
    `${APPROVAL_TOKEN_VERSION}.${body}`,
  );
  return `${APPROVAL_TOKEN_VERSION}.${body}.${signature}`;
}

export async function createApprovalTokenPair(input: {
  secret: string;
  workflowId: string;
  nowSeconds?: number;
  ttlSeconds?: number;
}): Promise<{
  approval_id: string;
  approve_token: string;
  reject_token: string;
  expires_at: string;
  exp: number;
}> {
  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  const ttlSeconds = input.ttlSeconds ?? DEFAULT_APPROVAL_TTL_SECONDS;
  const exp = nowSeconds + ttlSeconds;
  const approvalId = randomId("apr");
  const approve = await signApprovalToken(input.secret, {
    approval_id: approvalId,
    workflow_id: input.workflowId,
    decision: "approved",
    exp,
    nonce: randomId("n"),
  });
  const reject = await signApprovalToken(input.secret, {
    approval_id: approvalId,
    workflow_id: input.workflowId,
    decision: "rejected",
    exp,
    nonce: randomId("n"),
  });
  return {
    approval_id: approvalId,
    approve_token: approve,
    reject_token: reject,
    expires_at: new Date(exp * 1000).toISOString(),
    exp,
  };
}

export async function verifyApprovalToken(
  secret: string | null | undefined,
  token: string,
  nowSeconds?: number,
): Promise<ApprovalVerifyResult> {
  if (!secret) {
    return { ok: false, reason: "missing_secret" };
  }
  const parts = token.split(".");
  if (parts.length !== 3) {
    return { ok: false, reason: "malformed_token" };
  }
  const [version, body, signature] = parts;
  if (
    version !== APPROVAL_TOKEN_VERSION ||
    body === undefined ||
    signature === undefined ||
    !/^[0-9a-f]{64}$/.test(signature)
  ) {
    return { ok: false, reason: "malformed_token" };
  }

  const expected = await hmacSha256Hex(secret, `${version}.${body}`);
  if (!timingSafeEqualHex(signature, expected)) {
    return { ok: false, reason: "invalid_signature" };
  }

  const decoded = base64UrlToUtf8(body);
  if (decoded === null) {
    return { ok: false, reason: "invalid_payload" };
  }
  const payload = parsePayload(decoded);
  if (payload === null) {
    return { ok: false, reason: "invalid_payload" };
  }

  const now = nowSeconds ?? Math.floor(Date.now() / 1000);
  if (payload.exp <= now) {
    return { ok: false, reason: "expired" };
  }

  return { ok: true, payload };
}

export async function hashApprovalToken(token: string): Promise<string> {
  return sha256Hex(token);
}
