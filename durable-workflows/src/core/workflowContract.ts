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

/** Registry stage 3 — Proposal / SOW. Never send or sign from this workflow. */
export const PROPOSAL_IDEMPOTENCY_PREFIX = "proposal";
/** Registry stage 5 — Onboarding. No portal invites from this workflow. */
export const ONBOARDING_IDEMPOTENCY_PREFIX = "onboard";
/** Registry stage 7 — Website Care reporting. Delivery stays behind Eddie's gate. */
export const CARE_IDEMPOTENCY_PREFIX = "report";

export function proposalIdempotencyKey(
  engagementRef: string,
  sourceRevision: string,
): string {
  return `${PROPOSAL_IDEMPOTENCY_PREFIX}:${engagementRef}:${sourceRevision}`;
}

export function onboardingIdempotencyKey(
  accountRef: string,
  serviceRef: string,
): string {
  return `${ONBOARDING_IDEMPOTENCY_PREFIX}:${accountRef}:${serviceRef}`;
}

export function careIdempotencyKey(clientRef: string, periodId: string): string {
  return `${CARE_IDEMPOTENCY_PREFIX}:${clientRef}:${periodId}`;
}
