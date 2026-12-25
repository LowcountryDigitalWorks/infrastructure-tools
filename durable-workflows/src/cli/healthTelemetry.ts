#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { FilesystemClientOpsArtifactStore, artifactPaths } from "../client-ops/artifactStore.js";
import type { WorkflowRuntime } from "../core/intakeWorkflow.js";
import {
  FilesystemHealthArtifactStore,
  healthArtifactPaths,
} from "../health-telemetry/artifactStore.js";
import { collectClientHealth } from "../health-telemetry/collect.js";
import { runHealthAlertWorkflow } from "../health-telemetry/healthAlertWorkflow.js";
import { runPovFromTelemetryWorkflow } from "../health-telemetry/povHandoffWorkflow.js";
import { validateCollectHealthInput } from "../health-telemetry/validate.js";

function usage(): never {
  console.error(`Usage:
  npm run cli -- collect-health --input <path.json> [--out-dir <dir>] [--approve-local] [--live-probes]
  npm run cli -- build-pov-from-telemetry --input <path.json> [--out-dir <dir>] [--approve-local] [--live-probes]`);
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
      return { decision: "approved", approval_id: "apr_local_health_telemetry" };
    },
  };
}

export async function runHealthTelemetryCli(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  if (command !== "collect-health" && command !== "build-pov-from-telemetry") {
    usage();
  }

  const inputPath = readFlag(rest, "--input");
  if (!inputPath) {
    usage();
  }
  const outDir = readFlag(rest, "--out-dir") ?? "data/health-telemetry";
  const approveLocal = rest.includes("--approve-local");
  const liveProbes = rest.includes("--live-probes");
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

  const validated = validateCollectHealthInput(payload);
  if (!validated.ok) {
    console.log(JSON.stringify({ ok: false, reasons: validated.reasons }, null, 2));
    return 1;
  }

  const collected = await collectClientHealth(validated.value, {
    allowLiveProbes: liveProbes,
  });
  if (!collected.ok) {
    console.log(JSON.stringify({ ok: false, reasons: collected.reasons }, null, 2));
    return 1;
  }

  const healthStore = new FilesystemHealthArtifactStore(outDir);
  const snapshotPayload = JSON.stringify(collected.value, null, 2);
  await healthStore.put({
    operation_ref: collected.value.target.operation_ref,
    kind: "health_snapshot",
    run_id: `run_${command}_collect`,
    status: "collected",
    markdown: "",
    html: "",
    payload_json: snapshotPayload,
    ready_to_send: false,
    email_sent: false,
    message_sent: false,
    reasons: [],
    approval_event_type: null,
  });

  const runtime = approveLocal ? approvedRuntime() : waitingRuntime();

  if (command === "collect-health") {
    const alert = await runHealthAlertWorkflow({ artifacts: healthStore }, runtime, {
      run_id: `run_collect_health_${Date.now()}`,
      evaluation: collected.value,
    });
    const snapshotPaths = healthArtifactPaths(
      outDir,
      collected.value.target.operation_ref,
      "health_snapshot",
    );
    const alertPaths = healthArtifactPaths(
      outDir,
      collected.value.target.operation_ref,
      "health_alert",
    );
    console.log(
      JSON.stringify(
        {
          ok: true,
          command,
          overall: collected.value.overall,
          uptime_pct: collected.value.uptime_pct,
          alerts: collected.value.alerts,
          status: alert.record.status,
          ready_to_send: alert.record.ready_to_send,
          email_sent: alert.record.email_sent,
          message_sent: alert.record.message_sent,
          approval_event_type: alert.record.approval_event_type,
          artifacts: {
            snapshot: snapshotPaths,
            alert: alertPaths,
          },
        },
        null,
        2,
      ),
    );
    return 0;
  }

  const povStore = new FilesystemClientOpsArtifactStore(outDir);
  const pov = await runPovFromTelemetryWorkflow({ artifacts: povStore }, runtime, {
    run_id: `run_pov_from_telemetry_${Date.now()}`,
    evaluation: collected.value,
    billing_period: validated.value.billing_period,
    care: validated.value.care,
  });

  if (pov.record.status === "validation_failed") {
    console.log(JSON.stringify({ ok: false, ...pov.record }, null, 2));
    return 1;
  }

  await healthStore.put({
    operation_ref: pov.record.operation_ref,
    kind: "pov_from_telemetry",
    run_id: pov.record.run_id,
    status:
      pov.record.status === "waiting" ||
      pov.record.status === "ready_to_send" ||
      pov.record.status === "rejected" ||
      pov.record.status === "held" ||
      pov.record.status === "validation_failed"
        ? pov.record.status
        : "waiting",
    markdown: pov.record.markdown,
    html: pov.record.html,
    payload_json: JSON.stringify(pov.record, null, 2),
    ready_to_send: pov.record.ready_to_send,
    email_sent: false,
    message_sent: false,
    reasons: pov.record.reasons,
    approval_event_type: "eddie-approval",
  });

  const paths = artifactPaths(outDir, pov.record.operation_ref, "pov_report");
  console.log(
    JSON.stringify(
      {
        ok: true,
        command,
        replay: pov.replay,
        status: pov.record.status,
        ready_to_send: pov.record.ready_to_send,
        email_sent: pov.record.email_sent,
        message_sent: pov.record.message_sent,
        approval_event_type: pov.record.approval_event_type,
        artifacts: paths,
      },
      null,
      2,
    ),
  );
  return 0;
}

const isDirectRun =
  process.argv[1]?.includes("cli/healthTelemetry") ||
  process.argv[1]?.includes("cli\\healthTelemetry");
if (isDirectRun) {
  const code = await runHealthTelemetryCli(process.argv.slice(2));
  process.exit(code);
}
