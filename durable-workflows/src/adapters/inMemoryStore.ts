import {
  evaluateApprovalAcceptance,
  isApprovalAwaitingDelivery,
} from "../core/approvalDelivery.js";
import {
  REQUIRED_TABLES,
  type AcceptApprovalResult,
  type ApprovalDecision,
  type ApprovalRequestRecord,
  type AuditEventRecord,
  type CommercialRecord,
  type DeadLetterRecord,
  type FormalooDispatchRecord,
  type ProcessedEventRecord,
  type ReconciliationRunRecord,
  type SchemaStatus,
  type StoredReceipt,
  type WorkflowRunRecord,
  type WorkflowStepRecord,
  type WorkflowStore,
} from "../core/types.js";

export class InMemoryWorkflowStore implements WorkflowStore {
  private readonly processedByDedupe = new Map<string, ProcessedEventRecord>();
  private readonly processedByEventId = new Map<string, ProcessedEventRecord>();
  private readonly processedByIdempotency = new Map<string, ProcessedEventRecord>();
  private readonly processedByDigest = new Map<string, ProcessedEventRecord>();
  private readonly receipts = new Map<string, StoredReceipt>();
  private readonly receiptsByWorkflow = new Map<string, StoredReceipt>();
  private readonly approvals = new Map<string, ApprovalRequestRecord>();
  private readonly approvalsByWorkflow = new Map<string, ApprovalRequestRecord>();
  private readonly reconciliations = new Map<string, ReconciliationRunRecord>();
  private readonly dispatches = new Map<string, FormalooDispatchRecord>();
  private readonly commercial = new Map<string, CommercialRecord>();
  private readonly runs = new Map<string, WorkflowRunRecord>();
  private readonly runsByIdempotency = new Map<string, WorkflowRunRecord>();
  private readonly steps = new Map<string, WorkflowStepRecord>();
  private readonly deadLetters = new Map<string, DeadLetterRecord>();
  private readonly auditEvents: AuditEventRecord[] = [];

  async getSchemaStatus(): Promise<SchemaStatus> {
    return {
      ok: true,
      tables: [...REQUIRED_TABLES],
      missing_tables: [],
    };
  }

  async insertProcessedEvent(
    record: ProcessedEventRecord,
  ): Promise<"inserted" | "duplicate"> {
    if (
      this.processedByDedupe.has(record.dedupe_key) ||
      this.processedByIdempotency.has(record.idempotency_key) ||
      this.processedByDigest.has(record.payload_sha256)
    ) {
      return "duplicate";
    }
    this.processedByDedupe.set(record.dedupe_key, record);
    this.processedByEventId.set(record.event_id, record);
    this.processedByIdempotency.set(record.idempotency_key, record);
    this.processedByDigest.set(record.payload_sha256, record);
    return "inserted";
  }

  async getProcessedEvent(
    eventId: string,
  ): Promise<ProcessedEventRecord | null> {
    return this.processedByEventId.get(eventId) ?? null;
  }

  async getProcessedEventByDedupeKey(
    dedupeKey: string,
  ): Promise<ProcessedEventRecord | null> {
    return this.processedByDedupe.get(dedupeKey) ?? null;
  }

  async getProcessedEventByIdempotencyKey(
    idempotencyKey: string,
  ): Promise<ProcessedEventRecord | null> {
    return this.processedByIdempotency.get(idempotencyKey) ?? null;
  }

  async getProcessedEventByPayloadSha256(
    payloadSha256: string,
  ): Promise<ProcessedEventRecord | null> {
    return this.processedByDigest.get(payloadSha256) ?? null;
  }

  async getProcessedEventByWorkflowId(
    workflowId: string,
  ): Promise<ProcessedEventRecord | null> {
    return (
      [...this.processedByDedupe.values()].find(
        (record) => record.workflow_id === workflowId,
      ) ?? null
    );
  }

  async updateProcessedEventStatus(
    dedupeKey: string,
    status: string,
  ): Promise<void> {
    const current = this.processedByDedupe.get(dedupeKey);
    if (!current) {
      return;
    }
    const updated = { ...current, status };
    this.processedByDedupe.set(dedupeKey, updated);
    this.processedByEventId.set(updated.event_id, updated);
    this.processedByIdempotency.set(updated.idempotency_key, updated);
    this.processedByDigest.set(updated.payload_sha256, updated);
  }

  async listProcessedEventsByStatus(
    status: string,
  ): Promise<ProcessedEventRecord[]> {
    return [...this.processedByDedupe.values()].filter(
      (record) => record.status === status,
    );
  }

  async upsertReceipt(receipt: StoredReceipt): Promise<void> {
    this.receipts.set(receipt.receipt_id, receipt);
    this.receiptsByWorkflow.set(receipt.workflow_id, receipt);
  }

  async getReceipt(receiptId: string): Promise<StoredReceipt | null> {
    return this.receipts.get(receiptId) ?? null;
  }

  async getReceiptByWorkflowId(
    workflowId: string,
  ): Promise<StoredReceipt | null> {
    return this.receiptsByWorkflow.get(workflowId) ?? null;
  }

  async listReceipts(): Promise<StoredReceipt[]> {
    return [...this.receipts.values()];
  }

  async insertApprovalRequest(record: ApprovalRequestRecord): Promise<void> {
    this.approvals.set(record.approval_id, record);
    this.approvalsByWorkflow.set(record.workflow_id, record);
  }

  async getApprovalRequest(
    approvalId: string,
  ): Promise<ApprovalRequestRecord | null> {
    return this.approvals.get(approvalId) ?? null;
  }

  async getApprovalRequestByWorkflowId(
    workflowId: string,
  ): Promise<ApprovalRequestRecord | null> {
    return this.approvalsByWorkflow.get(workflowId) ?? null;
  }

  async consumeApprovalRequest(
    approvalId: string,
    decision: ApprovalDecision,
    consumedAt: string,
  ): Promise<"consumed" | "already_consumed" | "missing" | "expired"> {
    const current = this.approvals.get(approvalId);
    if (!current) {
      return "missing";
    }
    if (current.status === "consumed") {
      return "already_consumed";
    }
    if (current.status === "expired" || Date.parse(current.expires_at) <= Date.parse(consumedAt)) {
      current.status = "expired";
      return "expired";
    }
    const updated: ApprovalRequestRecord = {
      ...current,
      status: "consumed",
      consumed_at: consumedAt,
      decision,
    };
    this.approvals.set(approvalId, updated);
    this.approvalsByWorkflow.set(updated.workflow_id, updated);
    return "consumed";
  }

  async acceptApprovalDecision(input: {
    approvalId: string;
    workflowId: string;
    decision: ApprovalDecision;
    tokenHash: string;
    acceptedAt: string;
  }): Promise<AcceptApprovalResult> {
    const current = this.approvals.get(input.approvalId) ?? null;
    const verdict = evaluateApprovalAcceptance({
      record: current,
      workflowId: input.workflowId,
      decision: input.decision,
      tokenHash: input.tokenHash,
      acceptedAt: input.acceptedAt,
    });
    if (verdict === "expired" && current && current.status === "pending") {
      const expired = { ...current, status: "expired" as const };
      this.approvals.set(current.approval_id, expired);
      this.approvalsByWorkflow.set(expired.workflow_id, expired);
      return "expired";
    }
    if (verdict !== "accepted" || !current) {
      return verdict;
    }
    const updated: ApprovalRequestRecord = {
      ...current,
      status: "accepted",
      consumed_at: input.acceptedAt,
      decision: input.decision,
    };
    this.approvals.set(updated.approval_id, updated);
    this.approvalsByWorkflow.set(updated.workflow_id, updated);
    return "accepted";
  }

  async markApprovalDispatchUnknown(approvalId: string): Promise<void> {
    const current = this.approvals.get(approvalId);
    if (
      !current ||
      !["accepted", "delivering", "dispatch_unknown"].includes(current.status)
    ) {
      return;
    }
    const updated = { ...current, status: "dispatch_unknown" as const };
    this.approvals.set(approvalId, updated);
    this.approvalsByWorkflow.set(updated.workflow_id, updated);
  }

  async claimApprovalDelivery(approvalId: string): Promise<boolean> {
    const current = this.approvals.get(approvalId);
    if (!current || current.status !== "accepted") {
      return false;
    }
    const updated = { ...current, status: "delivering" as const };
    this.approvals.set(approvalId, updated);
    this.approvalsByWorkflow.set(updated.workflow_id, updated);
    return true;
  }

  async markApprovalDelivered(approvalId: string): Promise<void> {
    const current = this.approvals.get(approvalId);
    if (!current || current.status !== "delivering") {
      return;
    }
    const updated = { ...current, status: "delivered" as const };
    this.approvals.set(approvalId, updated);
    this.approvalsByWorkflow.set(updated.workflow_id, updated);
  }

  async markApprovalApplied(approvalId: string, appliedAt: string): Promise<void> {
    const current = this.approvals.get(approvalId);
    if (!current) {
      return;
    }
    const updated: ApprovalRequestRecord = {
      ...current,
      status: "applied",
      consumed_at: current.consumed_at ?? appliedAt,
    };
    this.approvals.set(approvalId, updated);
    this.approvalsByWorkflow.set(updated.workflow_id, updated);
  }

  async listApprovalsAwaitingDelivery(): Promise<ApprovalRequestRecord[]> {
    return [...this.approvals.values()].filter((record) =>
      isApprovalAwaitingDelivery(record.status),
    );
  }

  async insertReconciliationRun(record: ReconciliationRunRecord): Promise<void> {
    this.reconciliations.set(record.run_id, record);
  }

  async getLatestReconciliationRun(): Promise<ReconciliationRunRecord | null> {
    const runs = [...this.reconciliations.values()];
    return runs.at(-1) ?? null;
  }

  async listHeldReceipts(): Promise<StoredReceipt[]> {
    return [...this.receipts.values()].filter(
      (receipt) =>
        receipt.status === "HELD" ||
        receipt.status === "AMBIGUOUS_HOLD" ||
        receipt.status === "DISPATCHING",
    );
  }

  async upsertCommercialRecord(record: CommercialRecord): Promise<void> {
    this.commercial.set(record.scope_key, record);
  }

  async getCommercialRecord(scopeKey: string): Promise<CommercialRecord | null> {
    return this.commercial.get(scopeKey) ?? null;
  }

  async getCommercialRecordByServiceRef(
    serviceRef: string,
  ): Promise<CommercialRecord | null> {
    return (
      [...this.commercial.values()].find(
        (record) => record.service_ref === serviceRef,
      ) ?? null
    );
  }

  async reserveDispatch(
    record: FormalooDispatchRecord,
  ): Promise<"reserved" | "exists"> {
    if (this.dispatches.has(record.operation_key)) {
      return "exists";
    }
    this.dispatches.set(record.operation_key, record);
    return "reserved";
  }

  async getDispatch(
    operationKey: string,
  ): Promise<FormalooDispatchRecord | null> {
    return this.dispatches.get(operationKey) ?? null;
  }

  async updateDispatch(record: FormalooDispatchRecord): Promise<void> {
    this.dispatches.set(record.operation_key, record);
  }

  async upsertWorkflowRun(record: WorkflowRunRecord): Promise<void> {
    this.runs.set(record.run_id, record);
    this.runsByIdempotency.set(record.idempotency_key, record);
  }

  async getWorkflowRun(runId: string): Promise<WorkflowRunRecord | null> {
    return this.runs.get(runId) ?? null;
  }

  async getWorkflowRunByIdempotencyKey(
    idempotencyKey: string,
  ): Promise<WorkflowRunRecord | null> {
    return this.runsByIdempotency.get(idempotencyKey) ?? null;
  }

  async listWorkflowRuns(): Promise<WorkflowRunRecord[]> {
    return [...this.runs.values()];
  }

  async insertWorkflowStep(
    record: WorkflowStepRecord,
  ): Promise<"inserted" | "duplicate"> {
    const key = `${record.run_id}:${record.step_name}`;
    if (this.steps.has(key)) {
      return "duplicate";
    }
    this.steps.set(key, record);
    return "inserted";
  }

  async listWorkflowSteps(runId: string): Promise<WorkflowStepRecord[]> {
    return [...this.steps.values()].filter((step) => step.run_id === runId);
  }

  async insertDeadLetter(record: DeadLetterRecord): Promise<void> {
    this.deadLetters.set(record.dead_letter_id, record);
  }

  async getDeadLetter(deadLetterId: string): Promise<DeadLetterRecord | null> {
    return this.deadLetters.get(deadLetterId) ?? null;
  }

  async listDeadLetters(): Promise<DeadLetterRecord[]> {
    return [...this.deadLetters.values()];
  }

  async updateDeadLetter(record: DeadLetterRecord): Promise<void> {
    this.deadLetters.set(record.dead_letter_id, record);
  }

  async insertAuditEvent(record: AuditEventRecord): Promise<void> {
    this.auditEvents.push(record);
  }

  async listAuditEvents(runId?: string): Promise<AuditEventRecord[]> {
    if (!runId) {
      return [...this.auditEvents];
    }
    return this.auditEvents.filter((event) => event.run_id === runId);
  }

  listReconciliationRuns(): ReconciliationRunRecord[] {
    return [...this.reconciliations.values()];
  }
}
