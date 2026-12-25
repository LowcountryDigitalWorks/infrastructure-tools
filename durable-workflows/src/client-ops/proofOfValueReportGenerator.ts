import { htmlText, markdownPlain } from "./escape.js";
import { LDW_SUPPORT } from "./packages.js";
import { renderPrintDocument } from "./printHtml.js";
import {
  validateProofOfValueInput,
  type MonthlyProofOfValueInput,
  type ValidationResult,
} from "./validate.js";
import type { GeneratedArtifact } from "./onboardingPacketGenerator.js";

export type { MonthlyProofOfValueInput };

export interface ProofOfValueReportResult extends GeneratedArtifact {
  input: MonthlyProofOfValueInput;
}

function signed(value: number, digits = 1): string {
  const formatted = Number.isInteger(value) ? String(value) : value.toFixed(digits);
  return value > 0 ? `+${formatted}` : formatted;
}

function listMarkdown(items: readonly string[], emptyLabel: string): string {
  if (items.length === 0) {
    return `- ${emptyLabel}`;
  }
  return items.map((item) => `- ${markdownPlain(item)}`).join("\n");
}

function listHtml(items: readonly string[], emptyLabel: string): string {
  if (items.length === 0) {
    return `<li>${htmlText(emptyLabel)}</li>`;
  }
  return items.map((item) => `<li>${htmlText(item)}</li>`).join("");
}

export function renderProofOfValueMarkdown(
  input: MonthlyProofOfValueInput,
): string {
  return `# Monthly proof of value — ${markdownPlain(input.client_name)}

Billing period **${markdownPlain(input.billing_period)}** for \`${markdownPlain(input.domain)}\`.

## Snapshot

| Signal | Value |
| --- | --- |
| Operation ref | \`${markdownPlain(input.operation_ref)}\` |
| Uptime | ${input.uptime_pct.toFixed(2)}% |
| WQT quality score | ${input.wqt_quality_score} (${signed(input.wqt_quality_delta)}) |
| Reviews | ${input.review_count} (rating delta ${signed(input.rating_delta, 2)}) |

## SSL and security

${markdownPlain(input.ssl_security_summary)}

## Completed care tasks

${listMarkdown(input.completed_care_tasks, "No care tasks recorded for this period.")}

## Next month priorities

${listMarkdown(input.next_month_priorities, "Priorities will be confirmed with Eddie.")}

## Delivery

This report is a draft until Eddie approves it on wait-event \`eddie-approval\`. Nothing is emailed or messaged from this generator.

${LDW_SUPPORT.business_name} · ${LDW_SUPPORT.region}
`;
}

export function renderProofOfValueHtml(input: MonthlyProofOfValueInput): string {
  const bodyHtml = `
    <h1>Monthly proof of value</h1>
    <p class="meta">${htmlText(input.client_name)} · ${htmlText(input.domain)} · ${htmlText(input.billing_period)}</p>
    <p class="banner">Draft for Eddie's review. This report is not sent until the <code>eddie-approval</code> wait completes.</p>
    <h2>Snapshot</h2>
    <table>
      <tbody>
        <tr><th>Operation ref</th><td>${htmlText(input.operation_ref)}</td></tr>
        <tr><th>Uptime</th><td>${htmlText(`${input.uptime_pct.toFixed(2)}%`)}</td></tr>
        <tr><th>WQT quality score</th><td>${htmlText(String(input.wqt_quality_score))} (${htmlText(signed(input.wqt_quality_delta))})</td></tr>
        <tr><th>Reviews</th><td>${htmlText(String(input.review_count))} (rating delta ${htmlText(signed(input.rating_delta, 2))})</td></tr>
      </tbody>
    </table>
    <h2>SSL and security</h2>
    <p>${htmlText(input.ssl_security_summary)}</p>
    <h2>Completed care tasks</h2>
    <ul>${listHtml(input.completed_care_tasks, "No care tasks recorded for this period.")}</ul>
    <h2>Next month priorities</h2>
    <ul>${listHtml(input.next_month_priorities, "Priorities will be confirmed with Eddie.")}</ul>
    <h2>Support contact</h2>
    <p>${htmlText(LDW_SUPPORT.business_name)}<br>${htmlText(LDW_SUPPORT.region)}<br>${htmlText(LDW_SUPPORT.contact_line)}</p>
  `;

  return renderPrintDocument({
    title: `Proof of value — ${input.client_name} — ${input.billing_period}`,
    bodyHtml,
  });
}

export function generateProofOfValueReport(
  raw: unknown,
): ValidationResult<ProofOfValueReportResult> {
  const validated = validateProofOfValueInput(raw);
  if (!validated.ok) {
    return validated;
  }
  return {
    ok: true,
    value: {
      input: validated.value,
      markdown: renderProofOfValueMarkdown(validated.value),
      html: renderProofOfValueHtml(validated.value),
    },
  };
}
