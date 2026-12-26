import {
  LAB_FORM_ID,
  LAB_FORM_TITLE,
  LAB_WORKSPACE_ID,
  LAB_WORKSPACE_NAME,
} from "../../src/core/workflowContract.js";
import {
  LAB_OPERATION_FIELD_ALIAS,
  LAB_OPERATION_FIELD_MAX_LENGTH,
  LAB_OPERATION_FIELD_SLUG,
} from "../../src/core/operationKey.js";

/**
 * Pinned offline contract for live LDW LAB form piAiLYG1.
 * These fixtures never call Formaloo. They lock webhook, row, and field shapes
 * to Formaloo API v3.0 as used by this package.
 */
export const PIAILYG1_SCHEMA = {
  workspace_id: LAB_WORKSPACE_ID,
  workspace_name: LAB_WORKSPACE_NAME,
  form_id: LAB_FORM_ID,
  form_title: LAB_FORM_TITLE,
  api_version: "v3.0",
  fields: {
    [LAB_OPERATION_FIELD_SLUG]: {
      slug: LAB_OPERATION_FIELD_SLUG,
      alias: LAB_OPERATION_FIELD_ALIAS,
      admin_only: true,
      unique: true,
      required: false,
      max_length: LAB_OPERATION_FIELD_MAX_LENGTH,
    },
  },
} as const;

export const PIAILYG1_ROW_SLUG = "row_lab_contract_001";
export const PIAILYG1_OPERATION_REF = "op_lab_contract_001";
export const PIAILYG1_UPDATED_AT = "2026-12-02T22:56:14.191140Z";
export const PIAILYG1_RECEIVED_AT = "2026-12-24T09:00:00.000Z";

export function piAiLYG1FormSubmitWebhook(
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    event_type: "form_submit",
    event_id: "evt_lab_submit_001",
    slug: PIAILYG1_ROW_SLUG,
    submit_code: "test-submit-code",
    created_at: PIAILYG1_UPDATED_AT,
    updated_at: PIAILYG1_UPDATED_AT,
    data: {
      [LAB_OPERATION_FIELD_SLUG]: PIAILYG1_OPERATION_REF,
    },
    rendered_data: [
      {
        slug: LAB_OPERATION_FIELD_SLUG,
        alias: LAB_OPERATION_FIELD_ALIAS,
        title: "Synthetic operation reference",
        value: PIAILYG1_OPERATION_REF,
        raw_value: PIAILYG1_OPERATION_REF,
      },
    ],
    readable_data: {
      "Synthetic operation reference": PIAILYG1_OPERATION_REF,
      "Client name": "Ada Lovelace",
      Email: "ada@example.invalid",
      Summary: "Pinned piAiLYG1 schema-contract intake.",
    },
    ...overrides,
  };
}

export function piAiLYG1RowUpdateWebhook(): Record<string, unknown> {
  return {
    ...piAiLYG1FormSubmitWebhook(),
    event_type: "row_update",
    event_id: "evt_lab_submit_001",
    updated_at: "2026-12-02T23:10:00.000000Z",
    data: {
      field_Shq0yQ48: PIAILYG1_OPERATION_REF,
    },
  };
}

export function piAiLYG1RowPaymentWebhook(): Record<string, unknown> {
  return {
    ...piAiLYG1FormSubmitWebhook(),
    event_type: "row_payment",
    updated_at: "2026-12-02T23:20:00.000000Z",
  };
}

export function piAiLYG1V3RowResponse(
  fields: Record<string, unknown> = {
    [LAB_OPERATION_FIELD_SLUG]: PIAILYG1_OPERATION_REF,
  },
): Record<string, unknown> {
  return {
    data: {
      row: {
        slug: PIAILYG1_ROW_SLUG,
        created_at: PIAILYG1_UPDATED_AT,
        updated_at: PIAILYG1_UPDATED_AT,
        data: fields,
      },
    },
  };
}

export function piAiLYG1V3CreateResponse(
  fields: Record<string, unknown>,
): Record<string, unknown> {
  return piAiLYG1V3RowResponse(fields);
}
