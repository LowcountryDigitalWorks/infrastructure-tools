/**
 * Shared durable-workflow contract constants.
 *
 * Canonical wait-event name for IntakeWorkflow approval:
 *   eddie-approval
 *
 * business-operations#798 drafted the same wait as `qualification-decision`.
 * That draft name is not accepted at runtime. Sync #798 to APPROVAL_EVENT_TYPE.
 */

export const LAB_WORKSPACE_ID = "rznrlPYZ";
export const LAB_WORKSPACE_NAME = "LDW LAB";
export const LAB_FORM_ID = "piAiLYG1";
export const LAB_FORM_TITLE =
  "LDW LAB — Webhook Update Qualification v0.1";

export const APPROVAL_EVENT_TYPE = "eddie-approval";
export const APPROVAL_WAIT_TIMEOUT = "30 days";

/** Draft alias from business-operations#798. Not a runtime event name. */
export const REGISTRY_DRAFT_APPROVAL_EVENT_ALIAS = "qualification-decision";

export const FORMALOO_V3_CREATE_PATH = "/v3.0/forms/{formSlug}/rows/";
export const FORMALOO_V3_ROW_PATH = "/v3.0/rows/{rowSlug}/";
