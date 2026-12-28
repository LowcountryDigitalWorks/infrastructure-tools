import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { APPROVAL_EVENT_TYPE } from "../src/core/workflowContract.js";
import { runSandboxProof } from "../src/sandboxProof.js";
import {
  SANDBOX_FORM_ID,
  SANDBOX_OPERATION_FIELD,
  SANDBOX_OPERATION_REF,
  SANDBOX_WORKSPACE_ID,
  formalooLabSandboxFormSubmit,
} from "./fixtures/formalooLabSandbox.js";

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("Formaloo LAB sandbox proof", () => {
  it("pins sanitized LAB identifiers and the canonical wait-event", () => {
    const body = formalooLabSandboxFormSubmit();
    expect(SANDBOX_WORKSPACE_ID).toBe("rznrlPYZ");
    expect(SANDBOX_FORM_ID).toBe("piAiLYG1");
    expect(SANDBOX_OPERATION_FIELD).toBe("Shq0yQ48");
    expect(SANDBOX_OPERATION_REF).toBe("op_lab_sandbox_001");
    expect(APPROVAL_EVENT_TYPE).toBe("eddie-approval");
    expect(body.event_type).toBe("form_submit");
    expect(body.slug).toBe("row_lab_sandbox_001");
    expect((body.data as Record<string, unknown>).Shq0yQ48).toBe(
      SANDBOX_OPERATION_REF,
    );
  });

  it("runs the offline Formaloo LAB -> eddie-approval -> resume -> audit path", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ldw-sandbox-proof-"));
    tempDirs.push(dir);
    const result = await runSandboxProof({ workDir: dir });
    expect(result.ok).toBe(true);
    expect(result.steps.map((step) => step.name)).toEqual([
      "healthz",
      "ingest_formaloo_lab_submit",
      "idempotent_webhook_replay",
      "pause_on_eddie_approval",
      "resume_on_eddie_approval",
      "ingest_same_operation_ref_new_row",
      "operation_ref_dispatch_dedupe",
      "dead_letter_capture",
      "dead_letter_replay",
      "proposal_resume_after_replay",
      "audit_export",
    ]);
    expect(result.steps.every((step) => step.ok)).toBe(true);

    const receipt = JSON.parse(readFileSync(result.intake_receipt_path, "utf8")) as {
      status: string;
      readback_verified: boolean;
    };
    expect(receipt.status).toBe("COMPLETED");
    expect(receipt.readback_verified).toBe(true);

    const audit = JSON.parse(readFileSync(result.audit_export_path, "utf8")) as {
      audit_events: unknown[];
      dead_letters: Array<{ status: string }>;
    };
    expect(audit.audit_events.length).toBeGreaterThan(0);
    expect(audit.dead_letters.some((letter) => letter.status === "replayed")).toBe(
      true,
    );

    const rerun = await runSandboxProof({ workDir: dir });
    expect(rerun.ok).toBe(true);
  });

  it("fails closed when live Formaloo credentials are present", async () => {
    const previous = process.env.FORMALOO_API_TOKEN;
    process.env.FORMALOO_API_TOKEN = "should-not-run";
    try {
      await expect(runSandboxProof()).rejects.toThrow(/offline-only/);
    } finally {
      if (previous === undefined) {
        delete process.env.FORMALOO_API_TOKEN;
      } else {
        process.env.FORMALOO_API_TOKEN = previous;
      }
    }
  });
});
