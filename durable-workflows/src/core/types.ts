export const RECEIPT_STATUSES = [
  "PENDING",
  "AWAITING_APPROVAL",
  "REJECTED",
  "APPROVAL_TIMEOUT",
  "VALIDATION_FAILED",
  "COMPLETED",
  "DISPATCHING",
  "HELD",
  "AMBIGUOUS_HOLD",
] as const;

export const DISPATCH_STATUSES = ["DISPATCHING", "VERIFIED", "HELD"] as const;
export type DispatchStatus = (typeof DISPATCH_STATUSES)[number];

export type ReceiptStatus = (typeof RECEIPT_STATUSES)[number];

export const APPROVAL_DECISIONS = ["approved", "rejected"] as const;
export type ApprovalDecision = (typeof APPROVAL_DECISIONS)[number];

export type IntakeKind = "synthetic" | "client";

export type ProjectType = "website" | "automation" | "operations" | "other";

export type BudgetRange = "under_5k" | "5k_15k" | "15k_plus" | "unspecified";

export interface IntakePayload {
  intake_kind: IntakeKind;
  client_name: string;
  email: string;
  phone?: string;
  company?: string;
  project_type: ProjectType;
  summary: string;
  budget_range?: BudgetRange;
  notes?: string;
  operation_ref?: string;
}

export interface WorkflowEventContract {
  event_id: string;
  idempotency_key: string;
  source: string;
  workspace_id: string;
  form_id: string;
  revision: number;
  payload: unknown;
  received_at: string;
}

export interface WorkflowReceipt {
  receipt_id: string;
  workflow_id: string;
  status: ReceiptStatus;
  formaloo_record_id: string | null;
  readback_verified: boolean;
  ambiguous_hold_reason: string | null;
  completed_at: string | null;
}

export interface StoredReceipt extends WorkflowReceipt {
  event_id: string;
  normalized_payload_json: string | null;
  expected_fields_json: string | null;
  created_at: string;
}

export interface ProcessedEventRecord {
  dedupe_key: string;
  event_id: string;
  idempotency_key: string;
  payload_sha256: string;
  source: string;
  workspace_id: string;
  form_id: string;
  row_slug: string | null;
  event_type: string | null;
  source_updated_at: string | null;
  revision: number;
  payload_json: string;
  received_at: string;
  workflow_id: string;
  status: string;
}

export interface FormalooDispatchRecord {
  operation_key: string;
  workspace_id: string;
  form_id: string;
  operation_kind: string;
  logical_identity: string;
  status: DispatchStatus;
  formaloo_record_id: string | null;
  hold_reason: string | null;
  created_at: string;
  updated_at: string;
}

export const APPROVAL_REQUEST_STATUSES = [
  "pending",
  "accepted",
  "dispatch_unknown",
  "delivering",
  "delivered",
  "applied",
  "consumed",
  "expired",
] as const;
export type ApprovalRequestStatus = (typeof APPROVAL_REQUEST_STATUSES)[number];

export const PROCESSED_EVENT_START_PENDING = "start_pending";
export const PROCESSED_EVENT_STARTED = "started";
/** Legacy status written before start confirmation existed. Not proof of a created instance; reconcile before treating as started. */
export const PROCESSED_EVENT_ACCEPTED_LEGACY = "accepted";

export interface ApprovalRequestRecord {
  approval_id: string;
  workflow_id: string;
  event_id: string;
  approve_token_hash: string;
  reject_token_hash: string;
  status: ApprovalRequestStatus;
  expires_at: string;
  consumed_at: string | null;
  decision: ApprovalDecision | null;
  created_at: string;
}

export type AcceptApprovalResult =
  | "accepted"
  | "retry_delivery"
  | "already_applied"
  | "missing"
  | "expired"
  | "decision_conflict"
  | "token_mismatch"
  | "workflow_mismatch";

export interface ReconciliationRunRecord {
  run_id: string;
  started_at: string;
  completed_at: string | null;
  status: "running" | "completed" | "failed";
  report_json: string;
}

export const PRIMARY_PORTALS = ["CLIENTHUB", "FORMALOO"] as const;
export type PrimaryPortal = (typeof PRIMARY_PORTALS)[number];

export interface CommercialRecord {
  scope_key: string;
  workspace_id: string;
  form_id: string;
  stage: string;
  revision: number;
  draft_ref: string | null;
  source_revision: string | null;
  contract_ref: string | null;
  service_ref: string | null;
  primary_portal: PrimaryPortal | null;
  commercial_ready: boolean;
  updated_at: string;
}

export interface SchemaStatus {
  ok: boolean;
  tables: string[];
  missing_tables: string[];
}

export interface FormalooRecord {
  id: string;
  form_id: string;
  fields: Record<string, unknown>;
}

export type FormalooWriteResult =
  | { ok: true; record_id: string }
  | {
      ok: false;
      uncertain: boolean;
      reason: string;
      record_id?: string;
    };

export interface FormalooClient {
  createRecord(input: {
    formId: string;
    fields: Record<string, unknown>;
  }): Promise<FormalooWriteResult>;
  updateRecord(input: {
    formId: string;
    recordId: string;
    fields: Record<string, unknown>;
  }): Promise<FormalooWriteResult>;
  getRecord(input: {
    formId: string;
    recordId: string;
  }): Promise<FormalooRecord | null>;
  listRecords(input: { formId: string }): Promise<FormalooRecord[]>;
}

export interface WorkflowStore {
  getSchemaStatus(): Promise<SchemaStatus>;
  insertProcessedEvent(
    record: ProcessedEventRecord,
  ): Promise<"inserted" | "duplicate">;
  getProcessedEvent(eventId: string): Promise<ProcessedEventRecord | null>;
  getProcessedEventByDedupeKey(
    dedupeKey: string,
  ): Promise<ProcessedEventRecord | null>;
  getProcessedEventByIdempotencyKey(
    idempotencyKey: string,
  ): Promise<ProcessedEventRecord | null>;
  getProcessedEventByPayloadSha256(
    payloadSha256: string,
  ): Promise<ProcessedEventRecord | null>;
  getProcessedEventByWorkflowId(
    workflowId: string,
  ): Promise<ProcessedEventRecord | null>;
  updateProcessedEventStatus(dedupeKey: string, status: string): Promise<void>;
  listProcessedEventsByStatus(status: string): Promise<ProcessedEventRecord[]>;
  reserveDispatch(
    record: FormalooDispatchRecord,
  ): Promise<"reserved" | "exists">;
  getDispatch(operationKey: string): Promise<FormalooDispatchRecord | null>;
  updateDispatch(record: FormalooDispatchRecord): Promise<void>;
  upsertReceipt(receipt: StoredReceipt): Promise<void>;
  getReceipt(receiptId: string): Promise<StoredReceipt | null>;
  getReceiptByWorkflowId(workflowId: string): Promise<StoredReceipt | null>;
  listReceipts(): Promise<StoredReceipt[]>;
  insertApprovalRequest(record: ApprovalRequestRecord): Promise<void>;
  getApprovalRequest(approvalId: string): Promise<ApprovalRequestRecord | null>;
  getApprovalRequestByWorkflowId(
    workflowId: string,
  ): Promise<ApprovalRequestRecord | null>;
  consumeApprovalRequest(
    approvalId: string,
    decision: ApprovalDecision,
    consumedAt: string,
  ): Promise<"consumed" | "already_consumed" | "missing" | "expired">;
  acceptApprovalDecision(input: {
    approvalId: string;
    workflowId: string;
    decision: ApprovalDecision;
    tokenHash: string;
    acceptedAt: string;
  }): Promise<AcceptApprovalResult>;
  markApprovalDispatchUnknown(approvalId: string): Promise<void>;
  /** Durable delivery ownership: atomically moves accepted -> delivering. True only for the single owner. */
  claimApprovalDelivery(approvalId: string): Promise<boolean>;
  /** Transport returned successfully. delivering -> delivered. Not application. */
  markApprovalDelivered(approvalId: string): Promise<void>;
  markApprovalApplied(approvalId: string, appliedAt: string): Promise<void>;
  listApprovalsAwaitingDelivery(): Promise<ApprovalRequestRecord[]>;
  insertReconciliationRun(record: ReconciliationRunRecord): Promise<void>;
  getLatestReconciliationRun(): Promise<ReconciliationRunRecord | null>;
  listHeldReceipts(): Promise<StoredReceipt[]>;
  upsertCommercialRecord(record: CommercialRecord): Promise<void>;
  getCommercialRecord(scopeKey: string): Promise<CommercialRecord | null>;
  getCommercialRecordByServiceRef(
    serviceRef: string,
  ): Promise<CommercialRecord | null>;
  upsertWorkflowRun(record: WorkflowRunRecord): Promise<void>;
  getWorkflowRun(runId: string): Promise<WorkflowRunRecord | null>;
  getWorkflowRunByIdempotencyKey(
    idempotencyKey: string,
  ): Promise<WorkflowRunRecord | null>;
  listWorkflowRuns(): Promise<WorkflowRunRecord[]>;
  insertWorkflowStep(record: WorkflowStepRecord): Promise<"inserted" | "duplicate">;
  listWorkflowSteps(runId: string): Promise<WorkflowStepRecord[]>;
  insertDeadLetter(record: DeadLetterRecord): Promise<void>;
  getDeadLetter(deadLetterId: string): Promise<DeadLetterRecord | null>;
  listDeadLetters(): Promise<DeadLetterRecord[]>;
  updateDeadLetter(record: DeadLetterRecord): Promise<void>;
  insertAuditEvent(record: AuditEventRecord): Promise<void>;
  listAuditEvents(runId?: string): Promise<AuditEventRecord[]>;
}

export const WORKFLOW_KINDS = [
  "intake",
  "proposal",
  "onboarding",
  "care",
] as const;
export type WorkflowKind = (typeof WORKFLOW_KINDS)[number];

export const WORKFLOW_RUN_STATUSES = [
  "queued",
  "running",
  "waiting",
  "completed",
  "rejected",
  "held",
  "dead_lettered",
  "validation_failed",
] as const;
export type WorkflowRunStatus = (typeof WORKFLOW_RUN_STATUSES)[number];

export const DEAD_LETTER_STATUSES = ["open", "replayed"] as const;
export type DeadLetterStatus = (typeof DEAD_LETTER_STATUSES)[number];

export interface WorkflowRunRecord {
  run_id: string;
  workflow_kind: WorkflowKind;
  status: WorkflowRunStatus;
  idempotency_key: string;
  opportunity_ref: string | null;
  engagement_ref: string | null;
  payload_json: string;
  result_json: string | null;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
}

export interface WorkflowStepRecord {
  step_id: string;
  run_id: string;
  step_name: string;
  status: string;
  detail_json: string | null;
  created_at: string;
}

export interface DeadLetterRecord {
  dead_letter_id: string;
  run_id: string;
  workflow_kind: WorkflowKind;
  reason: string;
  payload_json: string;
  status: DeadLetterStatus;
  created_at: string;
  replayed_at: string | null;
}

export interface AuditEventRecord {
  audit_id: string;
  run_id: string | null;
  actor: string;
  action: string;
  detail_json: string;
  created_at: string;
}

export const REQUIRED_TABLES = [
  "processed_events",
  "workflow_receipts",
  "approval_requests",
  "reconciliation_runs",
  "formaloo_dispatches",
  "commercial_records",
  "workflow_runs",
  "workflow_steps",
  "dead_letters",
  "audit_events",
] as const;

export const EVENT_ID_PATTERN = /^[a-zA-Z0-9_][a-zA-Z0-9-_]*$/;
export const MAX_EVENT_ID_LENGTH = 100;
