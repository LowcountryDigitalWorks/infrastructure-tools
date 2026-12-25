import {
  LAB_FORM_ID,
  LAB_WORKSPACE_ID,
} from "./core/workflowContract.js";
import {
  LAB_OPERATION_FIELD_ALIAS,
  LAB_OPERATION_FIELD_SLUG,
} from "./core/operationKey.js";

/**
 * Sanitized Formaloo LAB webhook fixtures for the $0 sandbox proof.
 * Identifiers match the pinned LDW LAB contract. No secrets, tokens, or live
 * submit codes are included. These fixtures never call Formaloo.
 */
export const SANDBOX_WORKSPACE_ID = LAB_WORKSPACE_ID;
export const SANDBOX_FORM_ID = LAB_FORM_ID;
export const SANDBOX_OPERATION_FIELD = LAB_OPERATION_FIELD_SLUG;
export const SANDBOX_OPERATION_ALIAS = LAB_OPERATION_FIELD_ALIAS;

export const SANDBOX_ROW_SLUG = "row_lab_sandbox_001";
export const SANDBOX_REPLAY_ROW_SLUG = "row_lab_sandbox_002";
export const SANDBOX_OPERATION_REF = "op_lab_sandbox_001";
export const SANDBOX_UPDATED_AT = "2026-12-25T12:00:00.000000Z";
export const SANDBOX_REPLAY_UPDATED_AT = "2026-12-25T12:05:00.000000Z";
export const SANDBOX_RECEIVED_AT = "2026-12-25T12:00:01.000Z";

export const SANDBOX_CLIENT_NAME = "Ada Lovelace";
export const SANDBOX_CLIENT_EMAIL = "ada@example.invalid";
export const SANDBOX_SUMMARY = "Sanitized Formaloo LAB sandbox intake.";

function labReadableData(): Record<string, string> {
  return {
    "Synthetic operation reference": SANDBOX_OPERATION_REF,
    "Client name": SANDBOX_CLIENT_NAME,
    Email: SANDBOX_CLIENT_EMAIL,
    Summary: SANDBOX_SUMMARY,
  };
}

function labRenderedData(): Array<Record<string, string>> {
  return [
    {
      slug: SANDBOX_OPERATION_FIELD,
      alias: SANDBOX_OPERATION_ALIAS,
      title: "Synthetic operation reference",
      value: SANDBOX_OPERATION_REF,
      raw_value: SANDBOX_OPERATION_REF,
    },
  ];
}

export function formalooLabSandboxFormSubmit(
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    event_type: "form_submit",
    event_id: "evt_lab_sandbox_001",
    slug: SANDBOX_ROW_SLUG,
    submit_code: "sandbox-submit-code",
    created_at: SANDBOX_UPDATED_AT,
    updated_at: SANDBOX_UPDATED_AT,
    data: {
      [SANDBOX_OPERATION_FIELD]: SANDBOX_OPERATION_REF,
    },
    rendered_data: labRenderedData(),
    readable_data: labReadableData(),
    workspace_id: SANDBOX_WORKSPACE_ID,
    form_id: SANDBOX_FORM_ID,
    ...overrides,
  };
}

export function formalooLabSandboxReplaySubmit(): Record<string, unknown> {
  return formalooLabSandboxFormSubmit();
}

export function formalooLabSandboxSameOperationRefNewRow(): Record<string, unknown> {
  return formalooLabSandboxFormSubmit({
    event_id: "evt_lab_sandbox_002",
    slug: SANDBOX_REPLAY_ROW_SLUG,
    created_at: SANDBOX_REPLAY_UPDATED_AT,
    updated_at: SANDBOX_REPLAY_UPDATED_AT,
  });
}

export function formalooLabSandboxSeedFields(): Record<string, unknown> {
  return {
    [SANDBOX_OPERATION_FIELD]: SANDBOX_OPERATION_REF,
    [SANDBOX_OPERATION_ALIAS]: SANDBOX_OPERATION_REF,
    client_name: SANDBOX_CLIENT_NAME,
    email: SANDBOX_CLIENT_EMAIL,
    summary: SANDBOX_SUMMARY,
  };
}
