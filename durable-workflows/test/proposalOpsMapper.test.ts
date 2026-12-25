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
