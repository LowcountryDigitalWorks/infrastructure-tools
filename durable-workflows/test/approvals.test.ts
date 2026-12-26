import { describe, expect, it } from "vitest";
import {
  createApprovalTokenPair,
  signApprovalToken,
  verifyApprovalToken,
} from "../src/core/approvals.js";
import { TEST_APPROVAL_SECRET } from "./helpers.js";

describe("approval tokens", () => {
  const now = 1_800_000_000;

  it("signs and verifies an approval token", async () => {
    const token = await signApprovalToken(TEST_APPROVAL_SECRET, {
      approval_id: "apr_1",
      workflow_id: "evt_1",
      decision: "approved",
      exp: now + 60,
      nonce: "n_1",
    });
    const result = await verifyApprovalToken(TEST_APPROVAL_SECRET, token, now);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.payload.decision).toBe("approved");
      expect(result.payload.workflow_id).toBe("evt_1");
    }
  });

  it("rejects a tampered token with a constant-time signature check", async () => {
    const token = await signApprovalToken(TEST_APPROVAL_SECRET, {
      approval_id: "apr_1",
      workflow_id: "evt_1",
      decision: "approved",
      exp: now + 60,
      nonce: "n_1",
    });
    const tampered = `${token.slice(0, -2)}aa`;
    const result = await verifyApprovalToken(
      TEST_APPROVAL_SECRET,
      tampered,
      now,
    );
    expect(result).toEqual({ ok: false, reason: "invalid_signature" });
  });

  it("rejects expired tokens", async () => {
    const token = await signApprovalToken(TEST_APPROVAL_SECRET, {
      approval_id: "apr_1",
      workflow_id: "evt_1",
      decision: "rejected",
      exp: now - 1,
      nonce: "n_1",
    });
    const result = await verifyApprovalToken(TEST_APPROVAL_SECRET, token, now);
    expect(result).toEqual({ ok: false, reason: "expired" });
  });

  it("creates distinct single-use approve and reject tokens", async () => {
    const pair = await createApprovalTokenPair({
      secret: TEST_APPROVAL_SECRET,
      workflowId: "evt_pair",
      nowSeconds: now,
      ttlSeconds: 120,
    });
    expect(pair.approve_token).not.toBe(pair.reject_token);
    const approve = await verifyApprovalToken(
      TEST_APPROVAL_SECRET,
      pair.approve_token,
      now,
    );
    const reject = await verifyApprovalToken(
      TEST_APPROVAL_SECRET,
      pair.reject_token,
      now,
    );
    expect(approve.ok && approve.payload.decision === "approved").toBe(true);
    expect(reject.ok && reject.payload.decision === "rejected").toBe(true);
  });
});
