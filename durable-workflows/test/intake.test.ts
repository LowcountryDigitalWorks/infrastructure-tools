import { describe, expect, it } from "vitest";
import { validateAndNormalizeIntake } from "../src/core/intake.js";
import { sampleEvent, samplePayload } from "./helpers.js";

describe("intake validation and normalization", () => {
  const receivedAt = "2026-12-24T09:00:00.000Z";

  it("normalizes a valid synthetic intake payload", async () => {
    const event = sampleEvent({
      payload: samplePayload({
        email: "  Ada@Example.INVALID  ",
        client_name: "  Ada Lovelace  ",
      }),
    });
    const result = await validateAndNormalizeIntake(JSON.stringify(event), receivedAt);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.normalized.email).toBe("ada@example.invalid");
      expect(result.normalized.client_name).toBe("Ada Lovelace");
    }
  });

  it("rejects invalid JSON", async () => {
    const result = await validateAndNormalizeIntake("{", receivedAt);
    expect(result).toEqual({ ok: false, reasons: ["invalid_json"] });
  });

  it("returns explicit rejection reasons for schema violations", async () => {
    const event = sampleEvent({
      payload: {
        intake_kind: "synthetic",
        client_name: "",
        email: "not-an-email",
        project_type: "spaceship",
        summary: "<script>alert(1)</script>",
      },
    });
    const result = await validateAndNormalizeIntake(JSON.stringify(event), receivedAt);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.reasons).toEqual(
        expect.arrayContaining([
          "invalid_client_name",
          "invalid_email",
          "invalid_project_type",
          "unsafe_content",
        ]),
      );
    }
  });

  it("maps a Formaloo form_submit webhook into the LDW event contract", async () => {
    const body = {
      event_type: "form_submit",
      event_id: "xEJsGn",
      slug: "ZNtjCuScAjt349Rf",
      submit_code: "UZF9XpVgY4sr5zmF",
      updated_at: "2026-12-02T22:56:14.191140Z",
      readable_data: {
        "Synthetic operation reference": "op_lab_9",
      },
      rendered_data: [
        { slug: "Shq0yQ48", alias: "operation_ref", value: "op_lab_9" },
      ],
      data: { field_Shq0yQ48: "op_lab_9" },
    };
    const result = await validateAndNormalizeIntake(JSON.stringify(body), receivedAt, {
      workspace_id: "rznrlPYZ",
      form_id: "piAiLYG1",
      received_at: receivedAt,
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.event.source).toBe("formaloo");
      expect(result.event.form_id).toBe("piAiLYG1");
      expect(result.normalized.operation_ref).toBe("op_lab_9");
      expect(result.normalized.intake_kind).toBe("synthetic");
    }
  });
});
