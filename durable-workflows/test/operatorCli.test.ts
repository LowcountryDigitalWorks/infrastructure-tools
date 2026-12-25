import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { openSqliteStore } from "../src/adapters/sqliteStore.js";
import { runOperatorCli } from "../src/cli/operator.js";
import {
  applyCommercialTransition,
  commercialScopeKey,
  ensureCommercialLead,
} from "../src/core/commercialWorkflow.js";
import type { WorkflowRuntime } from "../src/core/intakeWorkflow.js";
import { runProposalWorkflow } from "../src/core/proposalWorkflow.js";
import { TEST_APPROVAL_SECRET } from "./helpers.js";

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
  delete process.env.SQLITE_PATH;
  delete process.env.APPROVAL_HMAC_SECRET;
});

function hangingRuntime(): WorkflowRuntime {
  return {
    async doStep(_name, fn) {
      return fn();
    },
    waitForApproval() {
      return new Promise(() => undefined);
    },
  };
}

describe("operator CLI", () => {
  it("reports status, inspects a run, exports audit, and approve-local resumes a waiting proposal", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ldw-cli-"));
    tempDirs.push(dir);
    const sqlitePath = join(dir, "cli.sqlite");
    process.env.SQLITE_PATH = sqlitePath;
    process.env.APPROVAL_HMAC_SECRET = TEST_APPROVAL_SECRET;
    const store = openSqliteStore(sqlitePath);
    const scope = commercialScopeKey("rznrlPYZ", "piAiLYG1");
    await ensureCommercialLead(store, "rznrlPYZ", "piAiLYG1");
    await applyCommercialTransition(store, {
      workspaceId: "rznrlPYZ",
      formId: "piAiLYG1",
      requestedStage: "QUALIFIED",
      requestedRevision: 2,
    });

    void runProposalWorkflow(
      { store, approvalSecret: TEST_APPROVAL_SECRET },
      hangingRuntime(),
      {
        run_id: "run_cli_1",
        opportunity_ref: scope,
        engagement_ref: "eng_cli",
        source_revision: "src_cli",
        draft_ref: "draft_cli",
        workspace_id: "rznrlPYZ",
        form_id: "piAiLYG1",
        scope_summary: "CLI scope",
        requested_revision: 3,
      },
    );

    const started = Date.now();
    while (Date.now() - started < 2000) {
      const run = await store.getWorkflowRun("run_cli_1");
      if (run?.status === "waiting") break;
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    expect((await store.getWorkflowRun("run_cli_1"))?.status).toBe("waiting");

    expect(await runOperatorCli(["status"])).toBe(0);
    expect(await runOperatorCli(["inspect", "run_cli_1"])).toBe(0);
    expect(await runOperatorCli(["dead-letters"])).toBe(0);
    const auditPath = join(dir, "audit.json");
    expect(await runOperatorCli(["export-audit", auditPath])).toBe(0);
    const exported = JSON.parse(readFileSync(auditPath, "utf8")) as {
      runs: unknown[];
    };
    expect(exported.runs.length).toBeGreaterThan(0);

    expect(await runOperatorCli(["approve-local", "run_cli_1"])).toBe(0);
    expect((await store.getWorkflowRun("run_cli_1"))?.status).toBe("completed");
  });
});
