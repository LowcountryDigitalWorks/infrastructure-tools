import { describe, expect, it } from "vitest";
import { mapIntakeToProposalRequest } from "../src/proposal-ops/intakeMapper.js";
import {
  LAB_FORM_ID,
  LAB_WORKSPACE_ID,
} from "../src/core/workflowContract.js";
import { LAB_OPERATION_FIELD_SLUG } from "../src/core/operationKey.js";

function structured(overrides: Record<string, unknown> = {}) {
  return {
    operation_ref: "op_proposal_001",
    client_name: "Harbor Light Bakery",
    contact_name: "Maya Chen",
    package_sku: "website-care",
    scope_summary: "Stand up monthly website care after takeover.",
    start_date: "2027-01-06",
    target_date: "2027-02-03",
    ...overrides,
  };
}

describe("proposal-ops intake mapper", () => {
  it("normalizes structured JSON into a validated ProposalRequest", () => {
    const result = mapIntakeToProposalRequest(
      structured({
        email: "Maya@Example.invalid",
        deliverables: ["Care baseline", "Monthly report draft"],
        eddie_approved_quote: "1,800.00",
        payment_kind: "one_off_invoice",
      }),
    );
    expect(result.ok).toBe(true);
    if (!result.ok) {
      throw new Error("expected mapped request");
    }
    expect(result.value.operation_ref).toBe("op_proposal_001");
    expect(result.value.email).toBe("maya@example.invalid");
    expect(result.value.eddie_approved_quote).toBe(1800);
    expect(result.value.deliverables).toEqual([
      "Care baseline",
      "Monthly report draft",
    ]);
  });

  it("maps a Formaloo piAiLYG1 payload using Shq0yQ48 operation_ref conventions", () => {
    const result = mapIntakeToProposalRequest({
      event_type: "form_submit",
      event_id: "evt_proposal_001",
      slug: "row_proposal_001",
      workspace_id: LAB_WORKSPACE_ID,
      form_id: LAB_FORM_ID,
      data: {
        [`field_${LAB_OPERATION_FIELD_SLUG}`]: "op_formaloo_proposal",
      },
      rendered_data: [
        {
          slug: LAB_OPERATION_FIELD_SLUG,
          alias: "operation_ref",
          title: "Synthetic operation reference",
          value: "op_formaloo_proposal",
          raw_value: "op_formaloo_proposal",
        },
      ],
      readable_data: {
        "Synthetic operation reference": "op_formaloo_proposal",
        "Client name": "Harbor Light Bakery",
        "Contact name": "Maya Chen",
        Email: "maya@example.invalid",
        Package: "founding-customer-50",
        Summary: "Founding customer care after launch.",
        "Start date": "2027-01-06",
        "Target date": "2027-02-03",
      },
    });
    expect(result.ok).toBe(true);
    if (!result.ok) {
      throw new Error("expected Formaloo mapping");
    }
    expect(result.value.operation_ref).toBe("op_formaloo_proposal");
    expect(result.value.package_sku).toBe("founding-customer-50");
    expect(result.value.workspace_id).toBe("rznrlPYZ");
    expect(result.value.form_id).toBe("piAiLYG1");
    expect(result.value.scope_summary).toContain("Founding customer care");
  });

  it("maps canonical aliases and live Formaloo commercial intake aliases", () => {
    const canonical = mapIntakeToProposalRequest(
      structured({
        budget_range: "1000_3000",
        website_url: "https://harborlightbakery.example",
        target_timeline: "Launch in 6 weeks",
      }),
    );
    expect(canonical.ok).toBe(true);
    if (!canonical.ok) {
      throw new Error("expected canonical aliases");
    }
    expect(canonical.value.package_sku).toBe("website-care");
    expect(canonical.value.budget_range).toBe("1000_3000");
    expect(canonical.value.website_url).toBe("https://harborlightbakery.example");
    expect(canonical.value.target_timeline).toBe("Launch in 6 weeks");

    const liveAliases = mapIntakeToProposalRequest({
      operation_ref: "op_live_alias_001",
      contact_name: "Maya Chen",
      email: "maya@example.invalid",
      client_name: "Harbor Light Bakery",
      website_url: "harborlightbakery.example",
      scope_summary: "Need a founding-customer care plan after launch.",
      target_timeline: "Start this month",
      service_needed: "Early Founding Customer ($50/mo)",
      budget_band: "Monthly retainer / Not sure",
    });
    expect(liveAliases.ok).toBe(true);
    if (!liveAliases.ok) {
      throw new Error("expected live alias mapping");
    }
    expect(liveAliases.value.package_sku).toBe("founding-customer-50");
    expect(liveAliases.value.budget_range).toBe("monthly_retainer_or_unsure");
    expect(liveAliases.value.website_url).toBe("harborlightbakery.example");
    expect(liveAliases.value.target_timeline).toBe("Start this month");
    expect(liveAliases.value.start_date).toBeUndefined();
    expect(liveAliases.value.target_date).toBeUndefined();
  });

  it("normalizes a realistic live avkWEpSV Formaloo submission payload", () => {
    const result = mapIntakeToProposalRequest({
      event_type: "form_submit",
      event_id: "evt_live_intake_001",
      slug: "row_live_intake_001",
      form: { slug: "avkWEpSV", title: "LDW commercial intake" },
      created_at: "2026-12-25T18:00:00.000000Z",
      updated_at: "2026-12-25T18:00:00.000000Z",
      data: {
        fld_contact: "Maya Chen",
        fld_email: "Maya@Example.invalid",
        fld_client: "Harbor Light Bakery",
        fld_site: "https://harborlightbakery.example",
        fld_scope: "Replace the brochure site and add a monthly care plan.",
        fld_timeline: "Kickoff in January, launch in six weeks",
        fld_service: { title: "Custom Website Build", slug: "custom-website-build" },
        fld_budget: { title: "$3,000 – $7,500", slug: "3000-7500" },
      },
      rendered_data: [
        {
          slug: "fld_contact",
          alias: "contact_name",
          title: "Contact name",
          value: "Maya Chen",
          raw_value: "Maya Chen",
        },
        {
          slug: "fld_email",
          alias: "email",
          title: "Email",
          value: "Maya@Example.invalid",
          raw_value: "Maya@Example.invalid",
        },
        {
          slug: "fld_client",
          alias: "client_name",
          title: "Business name",
          value: "Harbor Light Bakery",
          raw_value: "Harbor Light Bakery",
        },
        {
          slug: "fld_site",
          alias: "website_url",
          title: "Website URL",
          value: "https://harborlightbakery.example",
          raw_value: "https://harborlightbakery.example",
        },
        {
          slug: "fld_scope",
          alias: "scope_summary",
          title: "Scope summary",
          value: "Replace the brochure site and add a monthly care plan.",
          raw_value: "Replace the brochure site and add a monthly care plan.",
        },
        {
          slug: "fld_timeline",
          alias: "target_timeline",
          title: "Target timeline",
          value: "Kickoff in January, launch in six weeks",
          raw_value: "Kickoff in January, launch in six weeks",
        },
        {
          slug: "fld_service",
          alias: "service_needed",
          title: "Service needed",
          value: "Custom Website Build",
          raw_value: "custom-website-build",
        },
        {
          slug: "fld_budget",
          alias: "budget_band",
          title: "Budget band",
          value: "$3,000 – $7,500",
          raw_value: "3000-7500",
        },
      ],
      readable_data: {
        "Contact name": "Maya Chen",
        Email: "Maya@Example.invalid",
        "Business name": "Harbor Light Bakery",
        "Website URL": "https://harborlightbakery.example",
        "Scope summary": "Replace the brochure site and add a monthly care plan.",
        "Target timeline": "Kickoff in January, launch in six weeks",
        "Service needed": "Custom Website Build",
        "Budget band": "$3,000 – $7,500",
      },
    });
    expect(result.ok).toBe(true);
    if (!result.ok) {
      throw new Error(`expected live Formaloo mapping: ${result.reasons.join(",")}`);
    }
    expect(result.value.operation_ref).toBe("row_live_intake_001");
    expect(result.value.form_id).toBe("avkWEpSV");
    expect(result.value.contact_name).toBe("Maya Chen");
    expect(result.value.email).toBe("maya@example.invalid");
    expect(result.value.client_name).toBe("Harbor Light Bakery");
    expect(result.value.website_url).toBe("https://harborlightbakery.example");
    expect(result.value.scope_summary).toContain("brochure site");
    expect(result.value.target_timeline).toBe(
      "Kickoff in January, launch in six weeks",
    );
    expect(result.value.package_sku).toBe("astro-site-build");
    expect(result.value.budget_range).toBe("3000_7500");
    expect(result.value.eddie_approved_quote).toBeUndefined();
  });

  it("maps every live service_needed and budget_band choice", () => {
    const services: Array<[string, string]> = [
      ["Custom Website Build", "astro-site-build"],
      ["Website Care & Security Monitoring", "website-care"],
      ["Early Founding Customer ($50/mo)", "founding-customer-50"],
      ["Digital & AI Workflow Consulting", "ai-workflow-readiness"],
      ["Other / Not Sure Yet", "custom-engagement"],
    ];
    for (const [label, sku] of services) {
      const result = mapIntakeToProposalRequest({
        operation_ref: "op_service_map",
        client_name: "Harbor Light Bakery",
        contact_name: "Maya Chen",
        scope_summary: "Map the live service choice.",
        target_timeline: "Flexible",
        service_needed: label,
      });
      expect(result.ok && result.value.package_sku).toBe(sku);
    }

    const bands: Array<[string, string]> = [
      ["Under $1,000", "under_1000"],
      ["$1,000 – $3,000", "1000_3000"],
      ["$3,000 – $7,500", "3000_7500"],
      ["$7,500+", "7500_plus"],
      ["Monthly retainer / Not sure", "monthly_retainer_or_unsure"],
    ];
    for (const [label, range] of bands) {
      const result = mapIntakeToProposalRequest({
        operation_ref: "op_budget_map",
        client_name: "Harbor Light Bakery",
        contact_name: "Maya Chen",
        package_sku: "website-care",
        scope_summary: "Map the live budget band.",
        target_timeline: "Flexible",
        budget_band: label,
      });
      expect(result.ok && result.value.budget_range).toBe(range);
    }
  });

  it("rejects missing structured fields and invalid package SKUs", () => {
    const missing = mapIntakeToProposalRequest({ operation_ref: "op_bad" });
    expect(missing.ok).toBe(false);
    if (missing.ok) {
      throw new Error("expected validation failure");
    }
    expect(missing.reasons).toEqual(
      expect.arrayContaining([
        "missing_client_name",
        "missing_contact_name",
        "missing_package_sku",
        "missing_scope_summary",
        "missing_start_date",
        "missing_target_date",
      ]),
    );

    const invalidSku = mapIntakeToProposalRequest(
      structured({ package_sku: "not-a-real-sku" }),
    );
    expect(invalidSku.ok).toBe(false);
    if (invalidSku.ok) {
      throw new Error("expected invalid sku");
    }
    expect(invalidSku.reasons).toContain("invalid_package_sku");
  });
});
