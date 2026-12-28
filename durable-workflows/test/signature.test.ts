import { describe, expect, it } from "vitest";
import {
  signWebhookBody,
  verifyWebhookSignature,
} from "../src/core/signature.js";
import { TEST_WEBHOOK_SECRET } from "./helpers.js";

describe("webhook signature verification", () => {
  const rawBody = JSON.stringify({ event_id: "evt_1" });
  const now = 1_800_000_000;

  it("accepts a valid HMAC-SHA256 signature inside the replay window", async () => {
    const signed = await signWebhookBody(TEST_WEBHOOK_SECRET, rawBody, now);
    const result = await verifyWebhookSignature({
      rawBody,
      timestampHeader: signed.timestamp,
      signatureHeader: signed.signature,
      secret: TEST_WEBHOOK_SECRET,
      nowSeconds: now,
    });
    expect(result).toEqual({ ok: true, timestamp: now });
  });

  it("fails closed when the timestamp header is missing", async () => {
    const signed = await signWebhookBody(TEST_WEBHOOK_SECRET, rawBody, now);
    const result = await verifyWebhookSignature({
      rawBody,
      timestampHeader: null,
      signatureHeader: signed.signature,
      secret: TEST_WEBHOOK_SECRET,
      nowSeconds: now,
    });
    expect(result).toEqual({ ok: false, reason: "missing_timestamp" });
  });

  it("fails closed when the signature header is missing", async () => {
    const result = await verifyWebhookSignature({
      rawBody,
      timestampHeader: String(now),
      signatureHeader: null,
      secret: TEST_WEBHOOK_SECRET,
      nowSeconds: now,
    });
    expect(result).toEqual({ ok: false, reason: "missing_signature" });
  });

  it("fails closed on an invalid signature", async () => {
    const result = await verifyWebhookSignature({
      rawBody,
      timestampHeader: String(now),
      signatureHeader: "ab".repeat(32),
      secret: TEST_WEBHOOK_SECRET,
      nowSeconds: now,
    });
    expect(result).toEqual({ ok: false, reason: "invalid_signature" });
  });

  it("rejects stale timestamps outside the replay window", async () => {
    const signed = await signWebhookBody(TEST_WEBHOOK_SECRET, rawBody, now - 301);
    const result = await verifyWebhookSignature({
      rawBody,
      timestampHeader: signed.timestamp,
      signatureHeader: signed.signature,
      secret: TEST_WEBHOOK_SECRET,
      nowSeconds: now,
      windowSeconds: 300,
    });
    expect(result).toEqual({ ok: false, reason: "stale_timestamp" });
  });

  it("rejects a signature computed over a different body", async () => {
    const signed = await signWebhookBody(TEST_WEBHOOK_SECRET, rawBody, now);
    const result = await verifyWebhookSignature({
      rawBody: JSON.stringify({ event_id: "evt_tampered" }),
      timestampHeader: signed.timestamp,
      signatureHeader: signed.signature,
      secret: TEST_WEBHOOK_SECRET,
      nowSeconds: now,
    });
    expect(result).toEqual({ ok: false, reason: "invalid_signature" });
  });
});
