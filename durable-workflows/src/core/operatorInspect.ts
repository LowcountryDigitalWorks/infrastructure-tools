import { escapeHtml, APPROVAL_CSP } from "./approvalUi.js";
import type {
  AuditEventRecord,
  DeadLetterRecord,
  WorkflowRunRecord,
  WorkflowStepRecord,
  WorkflowStore,
} from "./types.js";

export interface OperatorSnapshot {
  generated_at: string;
  runs: Array<
    WorkflowRunRecord & {
      steps: WorkflowStepRecord[];
    }
  >;
  dead_letters: DeadLetterRecord[];
  audit_events: AuditEventRecord[];
}

export async function buildOperatorSnapshot(
  store: WorkflowStore,
  nowIso = new Date().toISOString(),
): Promise<OperatorSnapshot> {
  const runs = await store.listWorkflowRuns();
  const detailed = [];
  for (const run of runs) {
    detailed.push({
      ...run,
      steps: await store.listWorkflowSteps(run.run_id),
    });
  }
  return {
    generated_at: nowIso,
    runs: detailed,
    dead_letters: await store.listDeadLetters(),
    audit_events: await store.listAuditEvents(),
  };
}

function bucket(status: WorkflowRunRecord["status"]): string {
  switch (status) {
    case "queued":
    case "running":
    case "held":
      return "active";
    case "waiting":
      return "waiting";
    case "completed":
    case "rejected":
    case "validation_failed":
      return "completed";
    case "dead_lettered":
      return "dead-lettered";
    default: {
      const exhaustive: never = status;
      return exhaustive;
    }
  }
}

export function renderOperatorHtml(snapshot: OperatorSnapshot): string {
  const rows = snapshot.runs
    .map((run) => {
      const steps = run.steps
        .map(
          (step) =>
            `<li>${escapeHtml(step.step_name)} — ${escapeHtml(step.status)}</li>`,
        )
        .join("");
      return `<tr>
        <td>${escapeHtml(run.run_id)}</td>
        <td>${escapeHtml(run.workflow_kind)}</td>
        <td>${escapeHtml(bucket(run.status))}</td>
        <td>${escapeHtml(run.status)}</td>
        <td>${escapeHtml(run.idempotency_key)}</td>
        <td><ul>${steps}</ul></td>
      </tr>`;
    })
    .join("");
  const dead = snapshot.dead_letters
    .map(
      (letter) =>
        `<li>${escapeHtml(letter.dead_letter_id)} ${escapeHtml(letter.run_id)} ${escapeHtml(letter.reason)} ${escapeHtml(letter.status)}</li>`,
    )
    .join("");
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <link rel="stylesheet" href="/static/app.css">
  <title>LDW operator inspection</title>
</head>
<body>
  <main>
    <h1>Operator inspection</h1>
    <p>Read-only view of durable workflow runs. Generated ${escapeHtml(snapshot.generated_at)}.</p>
    <table>
      <thead>
        <tr><th>Run</th><th>Kind</th><th>Bucket</th><th>Status</th><th>Idempotency key</th><th>Steps</th></tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
    <h2>Dead letters</h2>
    <ul>${dead}</ul>
  </main>
</body>
</html>`;
}

export function operatorHtmlResponse(html: string, status = 200): Response {
  return new Response(html, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "content-security-policy": APPROVAL_CSP,
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "cache-control": "no-store",
    },
  });
}
