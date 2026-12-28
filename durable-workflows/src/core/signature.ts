import { hmacSha256Hex, timingSafeEqualHex } from "./crypto.js";

export const DEFAULT_SIGNATURE_WINDOW_SECONDS = 300;
export const TIMESTAMP_HEADER = "x-ldw-timestamp";
export const SIGNATURE_HEADER = "x-ldw-signature";

export type SignatureFailureReason =
  | "missing_timestamp"
  | "missing_signature"
  | "invalid_timestamp"
  | "stale_timestamp"
  | "invalid_signature"
  | "missing_secret";

export type SignatureVerificationResult =
  | { ok: true; timestamp: number }
  | { ok: false; reason: SignatureFailureReason };

export interface VerifyWebhookSignatureInput {
  rawBody: string;
  timestampHeader: string | null;
  signatureHeader: string | null;
  secret: string | null | undefined;
  nowSeconds?: number;
  windowSeconds?: number;
}

export function canonicalSignaturePayload(
  timestamp: string,
  rawBody: string,
): string {
  return `${timestamp}.${rawBody}`;
}

export async function signWebhookBody(
  secret: string,
  rawBody: string,
  timestampSeconds: number,
): Promise<{ timestamp: string; signature: string }> {
  const timestamp = String(timestampSeconds);
  const signature = await hmacSha256Hex(
    secret,
    canonicalSignaturePayload(timestamp, rawBody),
  );
  return { timestamp, signature };
}

function parseTimestamp(header: string): number | null {
  if (!/^[0-9]+$/.test(header)) {
    return null;
  }
  const value = Number.parseInt(header, 10);
  if (!Number.isSafeInteger(value) || value <= 0) {
    return null;
  }
  return value;
}

function normalizeSignatureHeader(header: string): string | null {
  const trimmed = header.trim();
  const hex = trimmed.toLowerCase().startsWith("sha256=")
    ? trimmed.slice("sha256=".length)
    : trimmed;
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    return null;
  }
  return hex.toLowerCase();
}

export async function verifyWebhookSignature(
  input: VerifyWebhookSignatureInput,
): Promise<SignatureVerificationResult> {
  if (!input.secret) {
    return { ok: false, reason: "missing_secret" };
  }
  if (input.timestampHeader === null || input.timestampHeader.trim() === "") {
    return { ok: false, reason: "missing_timestamp" };
  }
  if (input.signatureHeader === null || input.signatureHeader.trim() === "") {
    return { ok: false, reason: "missing_signature" };
  }

  const timestamp = parseTimestamp(input.timestampHeader.trim());
  if (timestamp === null) {
    return { ok: false, reason: "invalid_timestamp" };
  }

  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  const windowSeconds = input.windowSeconds ?? DEFAULT_SIGNATURE_WINDOW_SECONDS;
  const skew = Math.abs(nowSeconds - timestamp);
  if (skew > windowSeconds) {
    return { ok: false, reason: "stale_timestamp" };
  }

  const provided = normalizeSignatureHeader(input.signatureHeader);
  if (provided === null) {
    return { ok: false, reason: "invalid_signature" };
  }

  const expected = await hmacSha256Hex(
    input.secret,
    canonicalSignaturePayload(String(timestamp), input.rawBody),
  );

  if (!timingSafeEqualHex(provided, expected)) {
    return { ok: false, reason: "invalid_signature" };
  }

  return { ok: true, timestamp };
}
