import { htmlText, markdownPlain } from "./escape.js";
import {
  BILLING_RAIL_LABELS,
  LDW_SUPPORT,
  packageDefinition,
} from "./packages.js";
import { renderPrintDocument } from "./printHtml.js";
import {
  validateOnboardingInput,
  type ClientOnboardingInput,
  type ValidationResult,
} from "./validate.js";

export type { ClientOnboardingInput };

export interface GeneratedArtifact {
  markdown: string;
  html: string;
}

export interface OnboardingPacketResult extends GeneratedArtifact {
  input: ClientOnboardingInput;
}

const ASSET_CHECKLIST = [
  "Domain registrar login or delegated DNS access",
  "Cloudflare account invite or API-safe DNS records",
  "Google Analytics / Search Console access",
  "Brand kit: logo files, colors, fonts, and usage notes",
  "Current website admin or hosting access, if a site already exists",
  "Google Business Profile access when reputation work is in scope",
] as const;

function milestoneRows(input: ClientOnboardingInput): Array<{
  name: string;
  date: string;
  detail: string;
}> {
  return [
    {
      name: "Kickoff",
      date: input.start_date,
      detail: "Confirm scope, access, and the working checklist.",
    },
    {
      name: "Access and assets",
      date: input.start_date,
      detail: "DNS, Cloudflare, analytics, and brand-kit items collected.",
    },
    {
      name: "Build or care baseline",
      date: input.start_date,
      detail: "Work starts against the selected package.",
    },
    {
      name: "Target launch",
      date: input.target_launch_date,
      detail: "Launch or takeover target, pending Eddie's review.",
    },
  ];
}

export function renderOnboardingMarkdown(input: ClientOnboardingInput): string {
  const pack = packageDefinition(input.package_sku);
  const notes = input.custom_notes
    ? `\n## Notes from kickoff\n\n${markdownPlain(input.custom_notes)}\n`
    : "";
  const checklist = ASSET_CHECKLIST.map((item) => `- [ ] ${item}`).join("\n");
  const nextSteps = pack.next_steps.map((item) => `- ${item}`).join("\n");
  const milestones = milestoneRows(input)
    .map((row) => `- **${row.name}** (${row.date}): ${row.detail}`)
    .join("\n");

  return `# Welcome, ${markdownPlain(input.contact_name)}

This onboarding packet is for **${markdownPlain(input.client_name)}**.

Lowcountry Digital Works is glad to start this engagement from the ${LDW_SUPPORT.region}.

## Package

| Item | Detail |
| --- | --- |
| Operation ref | \`${markdownPlain(input.operation_ref)}\` |
| Package | ${markdownPlain(pack.name)} (\`${pack.sku}\`) |
| Commercial terms | ${markdownPlain(pack.price_label)} |
| Billing rail | ${markdownPlain(BILLING_RAIL_LABELS[input.billing_rail])} |
| Start date | ${input.start_date} |
| Target launch | ${input.target_launch_date} |

${markdownPlain(pack.summary)}

## What happens next

${nextSteps}

No customer email or message is sent from this generator. Eddie reviews the packet and approves delivery first.

## DNS / Cloudflare / Analytics / Brand-kit asset checklist

${checklist}

## Milestone schedule

${milestones}
${notes}
## Support contact

${LDW_SUPPORT.business_name}  
${LDW_SUPPORT.region}  
${LDW_SUPPORT.contact_line}

Operation ref: \`${markdownPlain(input.operation_ref)}\`
`;
}

export function renderOnboardingHtml(input: ClientOnboardingInput): string {
  const pack = packageDefinition(input.package_sku);
  const notes = input.custom_notes
    ? `<h2>Notes from kickoff</h2><p>${htmlText(input.custom_notes)}</p>`
    : "";
  const checklist = ASSET_CHECKLIST.map(
    (item) => `<li>${htmlText(item)}</li>`,
  ).join("");
  const nextSteps = pack.next_steps
    .map((item) => `<li>${htmlText(item)}</li>`)
    .join("");
  const milestones = milestoneRows(input)
    .map(
      (row) =>
        `<tr><td>${htmlText(row.name)}</td><td>${htmlText(row.date)}</td><td>${htmlText(row.detail)}</td></tr>`,
    )
    .join("");

  const bodyHtml = `
    <h1>Welcome, ${htmlText(input.contact_name)}</h1>
    <p class="meta">Onboarding packet for <strong>${htmlText(input.client_name)}</strong></p>
    <p class="banner">Draft for Eddie's review. This document is not sent until the <code>eddie-approval</code> wait completes.</p>
    <h2>Package</h2>
    <table>
      <tbody>
        <tr><th>Operation ref</th><td>${htmlText(input.operation_ref)}</td></tr>
        <tr><th>Package</th><td>${htmlText(pack.name)} (${htmlText(pack.sku)})</td></tr>
        <tr><th>Commercial terms</th><td>${htmlText(pack.price_label)}</td></tr>
        <tr><th>Billing rail</th><td>${htmlText(BILLING_RAIL_LABELS[input.billing_rail])}</td></tr>
        <tr><th>Start date</th><td>${htmlText(input.start_date)}</td></tr>
        <tr><th>Target launch</th><td>${htmlText(input.target_launch_date)}</td></tr>
      </tbody>
    </table>
    <p>${htmlText(pack.summary)}</p>
    <h2>What happens next</h2>
    <ol>${nextSteps}</ol>
    <h2>DNS / Cloudflare / Analytics / Brand-kit asset checklist</h2>
    <ul>${checklist}</ul>
    <h2>Milestone schedule</h2>
    <table>
      <thead><tr><th>Milestone</th><th>Date</th><th>Detail</th></tr></thead>
      <tbody>${milestones}</tbody>
    </table>
    ${notes}
    <h2>Support contact</h2>
    <p>${htmlText(LDW_SUPPORT.business_name)}<br>${htmlText(LDW_SUPPORT.region)}<br>${htmlText(LDW_SUPPORT.contact_line)}</p>
  `;

  return renderPrintDocument({
    title: `Onboarding packet — ${input.client_name}`,
    bodyHtml,
  });
}

export function generateOnboardingPacket(
  raw: unknown,
): ValidationResult<OnboardingPacketResult> {
  const validated = validateOnboardingInput(raw);
  if (!validated.ok) {
    return validated;
  }
  return {
    ok: true,
    value: {
      input: validated.value,
      markdown: renderOnboardingMarkdown(validated.value),
      html: renderOnboardingHtml(validated.value),
    },
  };
}
