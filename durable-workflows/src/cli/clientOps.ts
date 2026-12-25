#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { FilesystemClientOpsArtifactStore, artifactPaths } from "../client-ops/artifactStore.js";
import {
  runOnboardingPacketWorkflow,
  runProofOfValueWorkflow,
} from "../client-ops/clientOpsWorkflow.js";
import type { WorkflowRuntime } from "../core/intakeWorkflow.js";

function usage(): never {
  console.error(`Usage:
  npm run cli -- generate-onboarding --input <path.json> [--out-dir <dir>] [--approve-local]
  npm run cli -- generate-pov-report --input <path.json> [--out-dir <dir>] [--approve-local]`);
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
      return { decision: "approved", approval_id: "apr_local_client_ops" };
    },
  };
}

export async function runClientOpsCli(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  if (command !== "generate-onboarding" && command !== "generate-pov-report") {
    usage();
  }

  const inputPath = readFlag(rest, "--input");
  if (!inputPath) {
    usage();
  }
  const outDir = readFlag(rest, "--out-dir") ?? "data/client-ops";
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

  const artifacts = new FilesystemClientOpsArtifactStore(outDir);
  const runtime = approveLocal ? approvedRuntime() : waitingRuntime();
  const runId = `run_${command}_${Date.now()}`;
  const result =
    command === "generate-onboarding"
      ? await runOnboardingPacketWorkflow({ artifacts }, runtime, {
          run_id: runId,
          payload,
        })
      : await runProofOfValueWorkflow({ artifacts }, runtime, {
          run_id: runId,
          payload,
        });

  if (result.record.status === "validation_failed") {
    console.log(JSON.stringify({ ok: false, ...result.record }, null, 2));
    return 1;
  }

  const kind = command === "generate-onboarding" ? "onboarding_packet" : "pov_report";
  const paths = artifactPaths(outDir, result.record.operation_ref, kind);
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
        artifacts: paths,
      },
      null,
      2,
    ),
  );
  return 0;
}

const isDirectRun =
  process.argv[1]?.includes("cli/clientOps") ||
  process.argv[1]?.includes("cli\\clientOps");
if (isDirectRun) {
  const code = await runClientOpsCli(process.argv.slice(2));
  process.exit(code);
}
