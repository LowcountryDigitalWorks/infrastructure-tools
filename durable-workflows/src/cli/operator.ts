#!/usr/bin/env node
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { openSqliteStore } from "../adapters/sqliteStore.js";
import { replayDeadLetter } from "../core/deadLetterReplay.js";
import { buildOperatorSnapshot } from "../core/operatorInspect.js";
import { runCareWorkflow, type CareWorkflowInput } from "../core/careWorkflow.js";
import type { WorkflowRuntime } from "../core/intakeWorkflow.js";
import {
  MemoryOnboardingProviders,
  runOnboardingWorkflow,
  type OnboardingWorkflowInput,
} from "../core/onboardingWorkflow.js";
import {
  runProposalWorkflow,
  type ProposalWorkflowInput,
} from "../core/proposalWorkflow.js";
import type { WorkflowStore } from "../core/types.js";
import { runClientOpsCli } from "./clientOps.js";
import { runProposalOpsCli } from "./proposalOps.js";
import { runHealthTelemetryCli } from "./healthTelemetry.js";

function usage(): never {
  console.error(`Usage:
  npm run cli -- status
  npm run cli -- inspect <runId>
  npm run cli -- dead-letters
  npm run cli -- replay-dlq <id> --dry-run|--apply
  npm run cli -- export-audit <path>
  npm run cli -- approve-local <runId>
  npm run cli -- generate-onboarding --input <path.json> [--out-dir <dir>] [--approve-local]
  npm run cli -- generate-pov-report --input <path.json> [--out-dir <dir>] [--approve-local]
  npm run cli -- generate-proposal --input <path.json> [--out-dir <dir>] [--approve-local]
  npm run cli -- collect-health --input <path.json> [--out-dir <dir>] [--approve-local] [--live-probes]
  npm run cli -- build-pov-from-telemetry --input <path.json> [--out-dir <dir>] [--approve-local] [--live-probes]`);
  process.exit(2);
}

function sqlitePath(): string {
  return process.env.SQLITE_PATH ?? "data/durable-workflows.sqlite";
}

function approvalSecret(): string {
  return process.env.APPROVAL_HMAC_SECRET ?? "local-approval-hmac";
}

function resumeRuntime(store: WorkflowStore, runId: string): WorkflowRuntime {
  return {
    async doStep(_name, fn) {
      return fn();
    },
    async waitForApproval() {
      const approval = await store.getApprovalRequestByWorkflowId(runId);
      if (approval?.status === "consumed" && approval.decision) {
        return { decision: approval.decision, approval_id: approval.approval_id };
      }
      throw new Error("waiting_for_approval");
    },
  };
}

async function resumeRun(store: WorkflowStore, runId: string): Promise<void> {
  const run = await store.getWorkflowRun(runId);
  if (!run) {
    throw new Error("run_not_found");
  }
  const deps = {
    store,
    approvalSecret: approvalSecret(),
    actor: "local-operator-cli",
  };
  const runtime = resumeRuntime(store, runId);
  switch (run.workflow_kind) {
    case "proposal":
      await runProposalWorkflow(
        deps,
        runtime,
        JSON.parse(run.payload_json) as ProposalWorkflowInput,
      );
      return;
    case "onboarding":
      await runOnboardingWorkflow(
        { ...deps, providers: new MemoryOnboardingProviders() },
        runtime,
        JSON.parse(run.payload_json) as OnboardingWorkflowInput,
      );
      return;
    case "care":
      await runCareWorkflow(
        deps,
        runtime,
        JSON.parse(run.payload_json) as CareWorkflowInput,
      );
      return;
    case "intake":
      return;
    default: {
      const exhaustive: never = run.workflow_kind;
      throw new Error(`unsupported_workflow_kind:${exhaustive}`);
    }
  }
}

export async function runOperatorCli(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  if (!command) {
    usage();
  }
  if (command === "generate-onboarding" || command === "generate-pov-report") {
    return runClientOpsCli(argv);
  }
  if (command === "generate-proposal") {
    return runProposalOpsCli(argv);
  }
  if (command === "collect-health" || command === "build-pov-from-telemetry") {
    return runHealthTelemetryCli(argv);
  }
  const store = openSqliteStore(sqlitePath());

  switch (command) {
    case "status": {
      const snapshot = await buildOperatorSnapshot(store);
      const counts = {
        active: 0,
        waiting: 0,
        completed: 0,
        dead_lettered: 0,
      };
      for (const run of snapshot.runs) {
        if (run.status === "waiting") counts.waiting += 1;
        else if (run.status === "dead_lettered") counts.dead_lettered += 1;
        else if (
          run.status === "completed" ||
          run.status === "rejected" ||
          run.status === "validation_failed"
        ) {
          counts.completed += 1;
        } else {
          counts.active += 1;
        }
      }
      console.log(JSON.stringify({ counts, runs: snapshot.runs.length }, null, 2));
      return 0;
    }
    case "inspect": {
      const runId = rest[0];
      if (!runId) usage();
      const run = await store.getWorkflowRun(runId);
      if (!run) {
        console.error("run_not_found");
        return 1;
      }
      console.log(
        JSON.stringify(
          {
            run,
            steps: await store.listWorkflowSteps(runId),
            audit: await store.listAuditEvents(runId),
            approval: await store.getApprovalRequestByWorkflowId(runId),
          },
          null,
          2,
        ),
      );
      return 0;
    }
    case "dead-letters": {
      console.log(JSON.stringify(await store.listDeadLetters(), null, 2));
      return 0;
    }
    case "replay-dlq": {
      const id = rest[0];
      const mode = rest[1];
      if (!id || (mode !== "--dry-run" && mode !== "--apply")) usage();
      const result = await replayDeadLetter(
        { store, approvalSecret: approvalSecret(), actor: "local-operator-cli" },
        id,
        mode === "--apply",
      );
      console.log(JSON.stringify(result, null, 2));
      return result.action === "missing" ? 1 : 0;
    }
    case "export-audit": {
      const path = rest[0];
      if (!path) usage();
      mkdirSync(dirname(path), { recursive: true });
      const snapshot = await buildOperatorSnapshot(store);
      writeFileSync(path, `${JSON.stringify(snapshot, null, 2)}\n`, "utf8");
      console.log(JSON.stringify({ wrote: path, events: snapshot.audit_events.length }));
      return 0;
    }
    case "approve-local": {
      const runId = rest[0];
      if (!runId) usage();
      if (process.env.CLOUDFLARE_API_TOKEN || process.env.CF_API_TOKEN) {
        console.error("approve-local is local/offline only");
        return 1;
      }
      const approval = await store.getApprovalRequestByWorkflowId(runId);
      if (!approval) {
        console.error("approval_not_found");
        return 1;
      }
      const consumed = await store.consumeApprovalRequest(
        approval.approval_id,
        "approved",
        new Date().toISOString(),
      );
      if (consumed !== "consumed" && consumed !== "already_consumed") {
        console.error(consumed);
        return 1;
      }
      await resumeRun(store, runId);
      const run = await store.getWorkflowRun(runId);
      console.log(JSON.stringify({ ok: true, run }, null, 2));
      return 0;
    }
    default:
      usage();
  }
}

const isDirectRun = process.argv[1]?.includes("cli/operator") ||
  process.argv[1]?.includes("cli\\operator");
if (isDirectRun) {
  const code = await runOperatorCli(process.argv.slice(2));
  process.exit(code);
}
