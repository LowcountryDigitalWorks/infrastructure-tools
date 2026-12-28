#!/usr/bin/env node
import { readFileSync } from "node:fs";
import type { WorkflowRuntime } from "../core/intakeWorkflow.js";
import {
  FilesystemProposalOpsArtifactStore,
  artifactPaths,
} from "../proposal-ops/artifactStore.js";
import { runProposalOpsWorkflow } from "../proposal-ops/proposalWorkflow.js";

function usage(): never {
  console.error(`Usage:
  npm run cli -- generate-proposal --input <path.json> [--out-dir <dir>] [--approve-local]`);
  process.exit(2);
}

function readFlag(argv: string[], name: string): string | undefined {
  const index = argv.indexOf(name);
  if (index === -1) {
    return undefined;
  }
  return argv[index + 1];
}

function waitingRuntime(): WorkflowRuntime {
  return {
    async doStep(_name, fn) {
      return fn();
    },
    async waitForApproval() {
      throw new Error("waiting_for_approval");
    },
  };
}

function approvedRuntime(): WorkflowRuntime {
  return {
    async doStep(_name, fn) {
      return fn();
    },
    async waitForApproval() {
      return { decision: "approved", approval_id: "apr_local_proposal_ops" };
    },
  };
}

export async function runProposalOpsCli(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  if (command !== "generate-proposal") {
    usage();
  }

  const inputPath = readFlag(rest, "--input");
  if (!inputPath) {
    usage();
  }
  const outDir = readFlag(rest, "--out-dir") ?? "data/proposal-ops";
  const approveLocal = rest.includes("--approve-local");
  if (approveLocal && (process.env.CLOUDFLARE_API_TOKEN || process.env.CF_API_TOKEN)) {
    console.error("approve-local is local/offline only");
    return 1;
  }

  let payload: unknown;
  try {
    payload = JSON.parse(readFileSync(inputPath, "utf8")) as unknown;
  } catch {
    console.error("invalid_input_json");
    return 1;
  }

  const artifacts = new FilesystemProposalOpsArtifactStore(outDir);
  const runtime = approveLocal ? approvedRuntime() : waitingRuntime();
  const result = await runProposalOpsWorkflow({ artifacts }, runtime, {
    run_id: `run_generate_proposal_${Date.now()}`,
    payload,
  });

  if (result.record.status === "validation_failed") {
    console.log(JSON.stringify({ ok: false, ...result.record }, null, 2));
    return 1;
  }

  const paths = artifactPaths(outDir, result.record.operation_ref);
  console.log(
    JSON.stringify(
      {
        ok: true,
        replay: result.replay,
        status: result.record.status,
        ready_to_send: result.record.ready_to_send,
        email_sent: result.record.email_sent,
        message_sent: result.record.message_sent,
        approval_event_type: result.record.approval_event_type,
        payment_rail: result.record.payment_rail,
        price_label: result.record.price_label,
        artifacts: paths,
      },
      null,
      2,
    ),
  );
  return 0;
}

const isDirectRun =
  process.argv[1]?.includes("cli/proposalOps") ||
  process.argv[1]?.includes("cli\\proposalOps");
if (isDirectRun) {
  const code = await runProposalOpsCli(process.argv.slice(2));
  process.exit(code);
}
