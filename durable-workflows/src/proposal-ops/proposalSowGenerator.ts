import { htmlText, markdownPlain } from "./escape.js";
import {
  mapIntakeToProposalRequest,
  type ProposalRequest,
  type ValidationResult,
} from "./intakeMapper.js";
import {
  LDW_IDENTITY,
  packageDefinition,
  type PaymentKind,
} from "./packages.js";
import {
  decidePricing,
  paymentInstructions,
  type PricingDecision,
} from "./pricing.js";
import { renderPrintDocument } from "./printHtml.js";

export type { ProposalRequest };

export interface GeneratedDealPacket {
  input: ProposalRequest;
  pricing: PricingDecision;
  proposal_markdown: string;
  sow_markdown: string;
  html: string;
}

interface MilestoneRow {
  name: string;
  date: string;
  detail: string;
}

function deliverablesFor(input: ProposalRequest): string[] {
  if (input.deliverables && input.deliverables.length > 0) {
    return input.deliverables;
  }
  return [...packageDefinition(input.package_sku).default_deliverables];
}

function startLabel(input: ProposalRequest): string {
  return input.start_date ?? "Pending kickoff confirmation";
}

function targetLabel(input: ProposalRequest): string {
  return input.target_date ?? input.target_timeline ?? "Pending timeline confirmation";
}

function milestoneRows(input: ProposalRequest): MilestoneRow[] {
  const start = startLabel(input);
  const target = targetLabel(input);
  return [
    {
      name: "Kickoff",
      date: start,
      detail: "Confirm scope, access, and the working checklist.",
    },
    {
      name: "Draft delivery",
      date: start,
      detail: "Work proceeds against the agreed deliverables.",
    },
    {
      name: "Review",
      date: target,
      detail: "Eddie reviews the draft packet before any client send.",
    },
    {
      name: "Target completion",
      date: target,
      detail: "Target date pending Eddie's review and client acceptance.",
    },
  ];
}

function railLabel(decision: PricingDecision): string {
  switch (decision.payment_rail) {
    case "stripe":
      return "Stripe ($0/mo pay-as-you-go)";
    case "mercury_ach":
      return "Mercury Free ($0 ACH/wire)";
    default: {
      const exhaustive: never = decision.payment_rail;
      throw new Error(`unsupported_payment_rail:${exhaustive}`);
    }
  }
}

export function renderProposalMarkdown(
  input: ProposalRequest,
  pricing: PricingDecision,
): string {
  const pack = packageDefinition(input.package_sku);
  const deliverables = deliverablesFor(input)
    .map((item) => `- ${markdownPlain(item)}`)
    .join("\n");
  const instructions = paymentInstructions(pricing)
    .map((item) => `- ${item}`)
    .join("\n");
  const notes = input.custom_notes
    ? `\n## Notes from intake\n\n${markdownPlain(input.custom_notes)}\n`
    : "";
  const emailLine = input.email ? `| Email | ${markdownPlain(input.email)} |\n` : "";
  const websiteLine = input.website_url
    ? `| Website | ${markdownPlain(input.website_url)} |\n`
    : "";
  const timelineLine = input.target_timeline
    ? `| Target timeline | ${markdownPlain(input.target_timeline)} |\n`
    : "";
  const budgetLine = input.budget_range
    ? `| Client budget band | ${markdownPlain(input.budget_range)} |\n`
    : "";

  return `# Proposal for ${markdownPlain(input.client_name)}

Prepared for **${markdownPlain(input.contact_name)}**.

${LDW_IDENTITY.business_name} · ${LDW_IDENTITY.region}  
Founder: ${LDW_IDENTITY.founder}

This proposal is a draft. It is not sent until Eddie approves the \`eddie-approval\` wait.

## Executive summary

${markdownPlain(pack.summary)}

${markdownPlain(input.scope_summary)}

## Scope

| Item | Detail |
| --- | --- |
| Operation ref | \`${markdownPlain(input.operation_ref)}\` |
| Client | ${markdownPlain(input.client_name)} |
| Contact | ${markdownPlain(input.contact_name)} |
${emailLine}${websiteLine}| Package | ${markdownPlain(pack.name)} (\`${pack.sku}\`) |
| Start date | ${markdownPlain(startLabel(input))} |
| Target date | ${markdownPlain(targetLabel(input))} |
${timelineLine}${budgetLine}

## Deliverables

${deliverables}

## Timeline

- Kickoff: ${markdownPlain(startLabel(input))}
- Target completion: ${markdownPlain(targetLabel(input))}

## Package tier and pricing

| Item | Detail |
| --- | --- |
| Package | ${markdownPlain(pack.name)} (\`${pack.sku}\`) |
| Commercial terms | ${markdownPlain(pricing.price_label)} |
| Payment kind | ${pricing.payment_kind} |
| Payment rail | ${markdownPlain(railLabel(pricing))} |

Standard LDW package amounts are shown only after current commercial confirmation or an explicit Eddie-approved quote. Owner-confirmed special tiers stay as listed above.

## Payment and invoice instructions

${instructions}

## Next steps

- Eddie reviews this proposal and the attached SOW draft.
- After \`eddie-approval\`, the packet may be marked ready to send. This generator never sends email or messages.
- The client reviews the SOW draft, including the change-order clause, before any signature.
${notes}
## Contact

${LDW_IDENTITY.business_name}  
${LDW_IDENTITY.founder}  
${LDW_IDENTITY.region}  
${LDW_IDENTITY.contact_line}

Operation ref: \`${markdownPlain(input.operation_ref)}\`
`;
}

export function renderSowMarkdown(
  input: ProposalRequest,
  pricing: PricingDecision,
): string {
  const pack = packageDefinition(input.package_sku);
  const deliverables = deliverablesFor(input)
    .map((item) => `- ${markdownPlain(item)}`)
    .join("\n");
  const milestones = milestoneRows(input)
    .map((row) => `- **${row.name}** (${row.date}): ${row.detail}`)
    .join("\n");

  return `# Statement of Work (draft)

**[REVIEW BEFORE SIGNATURE]**

This SOW is a draft for ${markdownPlain(input.client_name)}. It is not an executed agreement. Do not sign until Eddie approves the packet and both parties review the commercial terms.

## Parties

- Provider: ${LDW_IDENTITY.business_name}, ${LDW_IDENTITY.region}
- Founder: ${LDW_IDENTITY.founder}
- Client: ${markdownPlain(input.client_name)}
- Contact: ${markdownPlain(input.contact_name)}
- Operation ref: \`${markdownPlain(input.operation_ref)}\`

## Scope of work

${markdownPlain(input.scope_summary)}

Package: ${markdownPlain(pack.name)} (\`${pack.sku}\`)  
Commercial terms: ${markdownPlain(pricing.price_label)}  
Payment rail: ${markdownPlain(railLabel(pricing))}

## Deliverables

${deliverables}

## Milestone schedule

${milestones}

## Change-order clause

Work outside the deliverables listed above requires a written change order approved by Eddie and the client contact. A change order states the added scope, timeline impact, and any commercial adjustment. Unapproved extra work is out of scope. Standard package amounts stay uncommitted until current LDW commercial confirmation or an Eddie-approved quote is recorded.

## Acceptance block

By signing below, the client contact confirms that the deliverables above match the agreed scope, subject to Eddie's prior approval of this draft.

Client name: ${markdownPlain(input.client_name)}  
Client contact: ${markdownPlain(input.contact_name)}  
Signature: _______________________________  
Date: _______________________________

Provider: ${LDW_IDENTITY.business_name}  
Eddie review: pending \`eddie-approval\`  
Signature: _______________________________  
Date: _______________________________
`;
}

export function renderDealPacketHtml(
  input: ProposalRequest,
  pricing: PricingDecision,
): string {
  const pack = packageDefinition(input.package_sku);
  const deliverables = deliverablesFor(input)
    .map((item) => `<li>${htmlText(item)}</li>`)
    .join("");
  const instructions = paymentInstructions(pricing)
    .map((item) => `<li>${htmlText(item)}</li>`)
    .join("");
  const milestones = milestoneRows(input)
    .map(
      (row) =>
        `<tr><td>${htmlText(row.name)}</td><td>${htmlText(row.date)}</td><td>${htmlText(row.detail)}</td></tr>`,
    )
    .join("");
  const notes = input.custom_notes
    ? `<h2>Notes from intake</h2><p>${htmlText(input.custom_notes)}</p>`
    : "";
  const emailRow = input.email
    ? `<tr><th>Email</th><td>${htmlText(input.email)}</td></tr>`
    : "";
  const websiteRow = input.website_url
    ? `<tr><th>Website</th><td>${htmlText(input.website_url)}</td></tr>`
    : "";
  const timelineRow = input.target_timeline
    ? `<tr><th>Target timeline</th><td>${htmlText(input.target_timeline)}</td></tr>`
    : "";
  const budgetRow = input.budget_range
    ? `<tr><th>Client budget band</th><td>${htmlText(input.budget_range)}</td></tr>`
    : "";

  const bodyHtml = `
    <h1>Proposal for ${htmlText(input.client_name)}</h1>
    <p class="meta">Prepared for <strong>${htmlText(input.contact_name)}</strong></p>
    <p class="banner">Draft for Eddie's review. This document is not sent until the <code>eddie-approval</code> wait completes.</p>
    <h2>Executive summary</h2>
    <p>${htmlText(pack.summary)}</p>
    <p>${htmlText(input.scope_summary)}</p>
    <h2>Scope</h2>
    <table>
      <tbody>
        <tr><th>Operation ref</th><td>${htmlText(input.operation_ref)}</td></tr>
        <tr><th>Client</th><td>${htmlText(input.client_name)}</td></tr>
        <tr><th>Contact</th><td>${htmlText(input.contact_name)}</td></tr>
        ${emailRow}
        ${websiteRow}
        <tr><th>Package</th><td>${htmlText(pack.name)} (${htmlText(pack.sku)})</td></tr>
        <tr><th>Start date</th><td>${htmlText(startLabel(input))}</td></tr>
        <tr><th>Target date</th><td>${htmlText(targetLabel(input))}</td></tr>
        ${timelineRow}
        ${budgetRow}
      </tbody>
    </table>
    <h2>Deliverables</h2>
    <ul>${deliverables}</ul>
    <h2>Timeline</h2>
    <p>Kickoff: ${htmlText(startLabel(input))}<br>Target completion: ${htmlText(targetLabel(input))}</p>
    <h2>Package tier and pricing</h2>
    <table>
      <tbody>
        <tr><th>Package</th><td>${htmlText(pack.name)} (${htmlText(pack.sku)})</td></tr>
        <tr><th>Commercial terms</th><td>${htmlText(pricing.price_label)}</td></tr>
        <tr><th>Payment kind</th><td>${htmlText(pricing.payment_kind)}</td></tr>
        <tr><th>Payment rail</th><td>${htmlText(railLabel(pricing))}</td></tr>
      </tbody>
    </table>
    <h2>Payment and invoice instructions</h2>
    <ul>${instructions}</ul>
    ${notes}
    <h1>Statement of Work (draft)</h1>
    <p class="review">[REVIEW BEFORE SIGNATURE]</p>
    <p>This SOW is a draft. It is not an executed agreement.</p>
    <h2>Parties</h2>
    <p>${htmlText(LDW_IDENTITY.business_name)} · ${htmlText(LDW_IDENTITY.region)}<br>${htmlText(LDW_IDENTITY.founder)}<br>Client: ${htmlText(input.client_name)} · ${htmlText(input.contact_name)}</p>
    <h2>Milestone schedule</h2>
    <table>
      <thead><tr><th>Milestone</th><th>Date</th><th>Detail</th></tr></thead>
      <tbody>${milestones}</tbody>
    </table>
    <h2>Change-order clause</h2>
    <p>Work outside the listed deliverables requires a written change order approved by Eddie and the client contact. Unapproved extra work is out of scope.</p>
    <h2>Acceptance block</h2>
    <p>Client signature: _______________________________<br>Date: _______________________________<br>Provider review remains pending <code>eddie-approval</code>.</p>
  `;

  return renderPrintDocument({
    title: `Proposal and SOW — ${input.client_name}`,
    bodyHtml,
  });
}

export function generateProposalSowPacket(
  raw: unknown,
): ValidationResult<GeneratedDealPacket> {
  const mapped = mapIntakeToProposalRequest(raw);
  if (!mapped.ok) {
    return mapped;
  }
  const pricingInput: {
    sku: ProposalRequest["package_sku"];
    eddie_approved_quote?: number;
    payment_kind?: PaymentKind;
  } = { sku: mapped.value.package_sku };
  if (mapped.value.eddie_approved_quote !== undefined) {
    pricingInput.eddie_approved_quote = mapped.value.eddie_approved_quote;
  }
  if (mapped.value.payment_kind !== undefined) {
    pricingInput.payment_kind = mapped.value.payment_kind;
  }
  const pricing = decidePricing(pricingInput);
  return {
    ok: true,
    value: {
      input: mapped.value,
      pricing,
      proposal_markdown: renderProposalMarkdown(mapped.value, pricing),
      sow_markdown: renderSowMarkdown(mapped.value, pricing),
      html: renderDealPacketHtml(mapped.value, pricing),
    },
  };
}
