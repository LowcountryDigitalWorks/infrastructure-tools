import { htmlText, markdownPlain } from "../client-ops/escape.js";
import { renderPrintDocument } from "../client-ops/printHtml.js";
import type { WorkflowRuntime } from "../core/intakeWorkflow.js";
import { APPROVAL_EVENT_TYPE } from "../core/workflowContract.js";
import {
  MemoryHealthArtifactStore,
  type HealthArtifactRecord,
  type HealthArtifactStore,
} from "./artifactStore.js";
import type { ClientHealthEvaluation, HealthAlert } from "./types.js";

export interface HealthAlertWorkflowDeps {
  artifacts?: HealthArtifactStore;
}

export interface HealthAlertWorkflowResult {
  record: HealthArtifactRecord;
  replay: boolean;
}

function isTerminal(status: HealthArtifactRecord["status"]): boolean {
  switch (status) {
    case "ready_to_send":
    case "rejected":
    case "validation_failed":
    case "no_alert":
    case "collected":
      return true;
    case "waiting":
    case "held":
      return false;
    default: {
      const exhaustive: never = status;
      return exhaustive;
    }
  }
}

export function renderHealthAlertMarkdown(
  evaluation: ClientHealthEvaluation,
): string {
  const alertLines =
    evaluation.alerts.length === 0
      ? "- No health alerts for this collection."
      : evaluation.alerts
          .map(
            (alert) =>
              `- **${markdownPlain(alert.severity)}** \`${markdownPlain(alert.code)}\`: ${markdownPlain(alert.message)}`,
          )
          .join("\n");

  return `# Client health alert — ${markdownPlain(evaluation.target.client_name)}

Domain \`${markdownPlain(evaluation.target.domain)}\` · overall **${markdownPlain(evaluation.overall)}**.

## Alerts

${alertLines}

## Snapshot

| Signal | Value |
| --- | --- |
| Operation ref | \`${markdownPlain(evaluation.target.operation_ref)}\` |
| HTTPS | ${evaluation.https.ok ? "available" : "down"} (${evaluation.https.status_code ?? "n/a"}) |
| Uptime | ${evaluation.uptime_pct.toFixed(2)}% |
| SSL days remaining | ${evaluation.ssl.days_remaining ?? "unknown"} |
| WQT score | ${evaluation.wqt ? `${evaluation.wqt.score} (${evaluation.wqt.delta})` : "n/a"} |
| Rating delta | ${evaluation.reputation ? evaluation.reputation.rating_delta : "n/a"} |

## Delivery

This alert is a draft until Eddie approves it on wait-event \`eddie-approval\`. Nothing is emailed or messaged from this workflow.
`;
}

export function renderHealthAlertHtml(evaluation: ClientHealthEvaluation): string {
  const items =
    evaluation.alerts.length === 0
      ? "<li>No health alerts for this collection.</li>"
      : evaluation.alerts
          .map(
            (alert: HealthAlert) =>
              `<li><strong>${htmlText(alert.severity)}</strong> <code>${htmlText(alert.code)}</code>: ${htmlText(alert.message)}</li>`,
          )
          .join("");

  const bodyHtml = `
    <h1>Client health alert</h1>
    <p class="meta">${htmlText(evaluation.target.client_name)} · ${htmlText(evaluation.target.domain)} · ${htmlText(evaluation.overall)}</p>
    <p class="banner">Draft for Eddie's review. This alert is not sent until the <code>eddie-approval</code> wait completes.</p>
    <h2>Alerts</h2>
    <ul>${items}</ul>
    <h2>Snapshot</h2>
    <table>
      <tbody>
        <tr><th>Operation ref</th><td>${htmlText(evaluation.target.operation_ref)}</td></tr>
        <tr><th>HTTPS</th><td>${htmlText(evaluation.https.ok ? "available" : "down")}</td></tr>
        <tr><th>Uptime</th><td>${htmlText(`${evaluation.uptime_pct.toFixed(2)}%`)}</td></tr>
        <tr><th>SSL days remaining</th><td>${htmlText(String(evaluation.ssl.days_remaining ?? "unknown"))}</td></tr>
      </tbody>
    </table>
  `;

  return renderPrintDocument({
    title: `Client health alert — ${evaluation.target.client_name}`,
    bodyHtml,
  });
}

function emptyRecord(
  runId: string,
  operationRef: string,
  status: HealthArtifactRecord["status"],
  reasons: string[],
): HealthArtifactRecord {
  return {
    operation_ref: operationRef,
    kind: "health_alert",
    run_id: runId,
    status,
    markdown: "",
    html: "",
    payload_json: "{}",
    ready_to_send: false,
    email_sent: false,
    message_sent: false,
    reasons,
    approval_event_type: APPROVAL_EVENT_TYPE,
  };
}

export async function runHealthAlertWorkflow(
  deps: HealthAlertWorkflowDeps,
  runtime: WorkflowRuntime,
  input: {
    run_id: string;
    evaluation: ClientHealthEvaluation;
    auto_send?: boolean;
  },
): Promise<HealthAlertWorkflowResult> {
  const store = deps.artifacts ?? new MemoryHealthArtifactStore();
  const operationRef = input.evaluation.target.operation_ref;

  if (input.auto_send === true) {
    return {
      record: emptyRecord(input.run_id, "blocked", "validation_failed", [
        "auto_send_forbidden",
      ]),
      replay: false,
    };
  }

  const existing = await store.get(operationRef, "health_alert");
  if (existing && isTerminal(existing.status)) {
    return { record: existing, replay: true };
  }

  const markdown = renderHealthAlertMarkdown(input.evaluation);
  const html = renderHealthAlertHtml(input.evaluation);
  const payloadJson = JSON.stringify(input.evaluation, null, 2);

  if (input.evaluation.alerts.length === 0) {
    const none: HealthArtifactRecord = {
      operation_ref: operationRef,
      kind: "health_alert",
      run_id: existing?.run_id ?? input.run_id,
      status: "no_alert",
      markdown,
      html,
      payload_json: payloadJson,
      ready_to_send: false,
      email_sent: false,
      message_sent: false,
      reasons: [],
      approval_event_type: APPROVAL_EVENT_TYPE,
    };
    await store.put(none);
    return { record: none, replay: false };
  }

  const draft: HealthArtifactRecord = {
    operation_ref: operationRef,
    kind: "health_alert",
    run_id: existing?.run_id ?? input.run_id,
    status: "waiting",
    markdown,
    html,
    payload_json: payloadJson,
    ready_to_send: false,
    email_sent: false,
    message_sent: false,
    reasons: [],
    approval_event_type: APPROVAL_EVENT_TYPE,
  };
  await store.put(draft);

  let approval;
  try {
    approval = await runtime.waitForApproval(APPROVAL_EVENT_TYPE, "30 days");
  } catch (error) {
    if (error instanceof Error && error.message === "waiting_for_approval") {
      return { record: draft, replay: false };
    }
    const held: HealthArtifactRecord = {
      ...draft,
      status: "held",
      ready_to_send: false,
      reasons: ["approval_timeout"],
    };
    await store.put(held);
    return { record: held, replay: false };
  }

  if (approval.decision === "rejected") {
    const rejected: HealthArtifactRecord = {
      ...draft,
      status: "rejected",
      ready_to_send: false,
    };
    await store.put(rejected);
    return { record: rejected, replay: false };
  }

  const ready: HealthArtifactRecord = {
    ...draft,
    status: "ready_to_send",
    ready_to_send: true,
    email_sent: false,
    message_sent: false,
  };
  await store.put(ready);
  return { record: ready, replay: false };
}
