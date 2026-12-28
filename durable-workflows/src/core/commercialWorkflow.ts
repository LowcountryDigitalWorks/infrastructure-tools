import {
  isLifecycleState,
  type LifecycleState,
} from "./lifecycle.js";
import {
  PRIMARY_PORTALS,
  type CommercialRecord,
  type PrimaryPortal,
  type WorkflowStore,
} from "./types.js";

export interface CommercialTransitionInput {
  workspaceId: string;
  formId: string;
  requestedStage: LifecycleState;
  requestedRevision: number;
  draftRef?: string;
  sourceRevision?: string;
  eddieApproved?: boolean;
  contractRef?: string;
  serviceRef?: string;
  commercialReady?: boolean;
  primaryPortal?: string;
  scopeKey?: string;
  nowIso?: string;
}

export type CommercialTransitionResult =
  | { action: "apply"; record: CommercialRecord }
  | { action: "noop"; reason: "replay"; record: CommercialRecord }
  | {
      action: "hold";
      reason:
        | "stale"
        | "cross_scope"
        | "illegal_transition"
        | "missing_draft_ref"
        | "missing_source_revision"
        | "missing_approval"
        | "missing_contract_ref"
        | "missing_service_ref"
        | "duplicate_service_ref"
        | "missing_commercial_ready"
        | "invalid_primary_portal"
        | "unknown_stage";
      record: CommercialRecord | null;
    };

const LOST_FROM = new Set<LifecycleState>(["LEAD", "QUALIFIED", "PROPOSED"]);

export function commercialScopeKey(workspaceId: string, formId: string): string {
  return `${workspaceId}/${formId}`;
}

function isPrimaryPortal(value: string | undefined): value is PrimaryPortal {
  return (
    typeof value === "string" &&
    (PRIMARY_PORTALS as readonly string[]).includes(value)
  );
}

function hold(
  reason: Extract<CommercialTransitionResult, { action: "hold" }>["reason"],
  record: CommercialRecord | null,
): CommercialTransitionResult {
  return { action: "hold", reason, record };
}

export async function ensureCommercialLead(
  store: WorkflowStore,
  workspaceId: string,
  formId: string,
  nowIso = new Date().toISOString(),
): Promise<CommercialRecord> {
  const scope = commercialScopeKey(workspaceId, formId);
  const existing = await store.getCommercialRecord(scope);
  if (existing) {
    return existing;
  }
  const created: CommercialRecord = {
    scope_key: scope,
    workspace_id: workspaceId,
    form_id: formId,
    stage: "LEAD",
    revision: 1,
    draft_ref: null,
    source_revision: null,
    contract_ref: null,
    service_ref: null,
    primary_portal: null,
    commercial_ready: false,
    updated_at: nowIso,
  };
  await store.upsertCommercialRecord(created);
  return created;
}

export async function applyCommercialTransition(
  store: WorkflowStore,
  input: CommercialTransitionInput,
): Promise<CommercialTransitionResult> {
  if (!isLifecycleState(input.requestedStage)) {
    return hold("unknown_stage", null);
  }

  const scope = commercialScopeKey(input.workspaceId, input.formId);
  if (input.scopeKey && input.scopeKey !== scope) {
    const existing = await store.getCommercialRecord(input.scopeKey);
    return hold("cross_scope", existing);
  }
  const current =
    (await store.getCommercialRecord(scope)) ??
    (await ensureCommercialLead(store, input.workspaceId, input.formId, input.nowIso));

  if (
    current.workspace_id !== input.workspaceId ||
    current.form_id !== input.formId
  ) {
    return hold("cross_scope", current);
  }
  if (input.requestedRevision < current.revision) {
    return hold("stale", current);
  }
  if (
    input.requestedStage === current.stage &&
    input.requestedRevision === current.revision
  ) {
    return { action: "noop", reason: "replay", record: current };
  }

  const from = current.stage as LifecycleState;
  const to = input.requestedStage;

  if (to === "LOST") {
    if (!LOST_FROM.has(from)) {
      return hold("illegal_transition", current);
    }
  } else if (from === "QUALIFIED" && to === "PROPOSED") {
    if (!input.draftRef) return hold("missing_draft_ref", current);
    if (!input.sourceRevision) return hold("missing_source_revision", current);
  } else if (from === "PROPOSED" && to === "WON") {
    if (!input.eddieApproved) return hold("missing_approval", current);
    if (!input.contractRef) return hold("missing_contract_ref", current);
    if (!input.serviceRef) return hold("missing_service_ref", current);
    const existingService = await store.getCommercialRecordByServiceRef(
      input.serviceRef,
    );
    if (existingService && existingService.scope_key !== scope) {
      return hold("duplicate_service_ref", current);
    }
  } else if (from === "WON" && to === "ACTIVE") {
    if (!input.commercialReady) return hold("missing_commercial_ready", current);
    if (!isPrimaryPortal(input.primaryPortal)) {
      return hold("invalid_primary_portal", current);
    }
  } else if (from === "ACTIVE" && to === "RENEWAL_DUE") {
    // allowed
  } else if (from === "RENEWAL_DUE" && to === "ENDED") {
    // allowed
  } else if (from === "ACTIVE" && to === "ENDED") {
    // allowed as a direct close
  } else if (from === "LEAD" && to === "QUALIFIED") {
    // allowed
  } else {
    return hold("illegal_transition", current);
  }

  const next: CommercialRecord = {
    ...current,
    stage: to,
    revision: input.requestedRevision,
    draft_ref: input.draftRef ?? current.draft_ref,
    source_revision: input.sourceRevision ?? current.source_revision,
    contract_ref: input.contractRef ?? current.contract_ref,
    service_ref: input.serviceRef ?? current.service_ref,
    primary_portal: isPrimaryPortal(input.primaryPortal)
      ? input.primaryPortal
      : current.primary_portal,
    commercial_ready: input.commercialReady ?? current.commercial_ready,
    updated_at: input.nowIso ?? new Date().toISOString(),
  };
  await store.upsertCommercialRecord(next);
  return { action: "apply", record: next };
}
