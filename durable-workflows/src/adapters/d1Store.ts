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

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  run(): Promise<{ success: boolean; meta?: { changes?: number } }>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
}

interface ReceiptRow {
  receipt_id: string;
  workflow_id: string;
  event_id: string;
  status: StoredReceipt["status"];
  formaloo_record_id: string | null;
  readback_verified: number;
  ambiguous_hold_reason: string | null;
  completed_at: string | null;
  normalized_payload_json: string | null;
  expected_fields_json: string | null;
  created_at: string;
}

function mapReceipt(row: ReceiptRow): StoredReceipt {
  return {
    receipt_id: row.receipt_id,
    workflow_id: row.workflow_id,
    event_id: row.event_id,
    status: row.status,
    formaloo_record_id: row.formaloo_record_id,
    readback_verified: row.readback_verified === 1,
    ambiguous_hold_reason: row.ambiguous_hold_reason,
    completed_at: row.completed_at,
    normalized_payload_json: row.normalized_payload_json,
    expected_fields_json: row.expected_fields_json,
    created_at: row.created_at,
  };
}

export class D1WorkflowStore implements WorkflowStore {
  constructor(private readonly db: D1DatabaseLike) {}

  async getSchemaStatus(): Promise<SchemaStatus> {
    const result = await this.db
      .prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' AND name != 'd1_migrations'",
      )
      .all<{ name: string }>();
    const tables = result.results.map((row) => row.name);
    const missing = REQUIRED_TABLES.filter((name) => !tables.includes(name));
    return {
      ok: missing.length === 0,
      tables,
      missing_tables: [...missing],
    };
  }

  async insertProcessedEvent(
    record: ProcessedEventRecord,
  ): Promise<"inserted" | "duplicate"> {
    try {
      await this.db
        .prepare(
          `INSERT INTO processed_events (
            dedupe_key, event_id, idempotency_key, payload_sha256, source,
            workspace_id, form_id, row_slug, event_type, source_updated_at,
            revision, payload_json, received_at, workflow_id, status
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          record.dedupe_key,
          record.event_id,
          record.idempotency_key,
          record.payload_sha256,
          record.source,
          record.workspace_id,
          record.form_id,
          record.row_slug,
          record.event_type,
          record.source_updated_at,
          record.revision,
          record.payload_json,
          record.received_at,
          record.workflow_id,
          record.status,
        )
        .run();
      return "inserted";
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (/UNIQUE|constraint/i.test(message)) {
        return "duplicate";
      }
      throw error;
    }
  }

  async getProcessedEvent(
    eventId: string,
  ): Promise<ProcessedEventRecord | null> {
    return (
      (await this.db
        .prepare("SELECT * FROM processed_events WHERE event_id = ?")
        .bind(eventId)
        .first<ProcessedEventRecord>()) ?? null
    );
  }

  async getProcessedEventByDedupeKey(
    dedupeKey: string,
  ): Promise<ProcessedEventRecord | null> {
    return (
      (await this.db
        .prepare("SELECT * FROM processed_events WHERE dedupe_key = ?")
        .bind(dedupeKey)
        .first<ProcessedEventRecord>()) ?? null
    );
  }

  async getProcessedEventByPayloadSha256(
    payloadSha256: string,
  ): Promise<ProcessedEventRecord | null> {
    return (
      (await this.db
        .prepare("SELECT * FROM processed_events WHERE payload_sha256 = ?")
        .bind(payloadSha256)
        .first<ProcessedEventRecord>()) ?? null
    );
  }

  async getProcessedEventByIdempotencyKey(
    idempotencyKey: string,
  ): Promise<ProcessedEventRecord | null> {
    return (
      (await this.db
        .prepare("SELECT * FROM processed_events WHERE idempotency_key = ?")
        .bind(idempotencyKey)
        .first<ProcessedEventRecord>()) ?? null
    );
  }

  async getProcessedEventByWorkflowId(
    workflowId: string,
  ): Promise<ProcessedEventRecord | null> {
    return (
      (await this.db
        .prepare("SELECT * FROM processed_events WHERE workflow_id = ?")
        .bind(workflowId)
        .first<ProcessedEventRecord>()) ?? null
    );
  }

  async updateProcessedEventStatus(
    dedupeKey: string,
    status: string,
  ): Promise<void> {
    await this.db
      .prepare("UPDATE processed_events SET status = ? WHERE dedupe_key = ?")
      .bind(status, dedupeKey)
      .run();
  }

  async listProcessedEventsByStatus(
    status: string,
  ): Promise<ProcessedEventRecord[]> {
    const result = await this.db
      .prepare("SELECT * FROM processed_events WHERE status = ?")
      .bind(status)
      .all<ProcessedEventRecord>();
    return result.results;
  }

  async upsertReceipt(receipt: StoredReceipt): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO workflow_receipts (
          receipt_id, workflow_id, event_id, status, formaloo_record_id,
          readback_verified, ambiguous_hold_reason, completed_at,
          normalized_payload_json, expected_fields_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(receipt_id) DO UPDATE SET
          status = excluded.status,
          formaloo_record_id = excluded.formaloo_record_id,
          readback_verified = excluded.readback_verified,
          ambiguous_hold_reason = excluded.ambiguous_hold_reason,
          completed_at = excluded.completed_at,
          normalized_payload_json = excluded.normalized_payload_json,
          expected_fields_json = excluded.expected_fields_json`,
      )
      .bind(
        receipt.receipt_id,
        receipt.workflow_id,
        receipt.event_id,
        receipt.status,
        receipt.formaloo_record_id,
        receipt.readback_verified ? 1 : 0,
        receipt.ambiguous_hold_reason,
        receipt.completed_at,
        receipt.normalized_payload_json,
        receipt.expected_fields_json,
        receipt.created_at,
      )
      .run();
  }

  async getReceipt(receiptId: string): Promise<StoredReceipt | null> {
    const row = await this.db
      .prepare("SELECT * FROM workflow_receipts WHERE receipt_id = ?")
      .bind(receiptId)
      .first<ReceiptRow>();
    return row ? mapReceipt(row) : null;
  }

  async getReceiptByWorkflowId(
    workflowId: string,
  ): Promise<StoredReceipt | null> {
    const row = await this.db
      .prepare("SELECT * FROM workflow_receipts WHERE workflow_id = ?")
      .bind(workflowId)
      .first<ReceiptRow>();
    return row ? mapReceipt(row) : null;
  }

  async listReceipts(): Promise<StoredReceipt[]> {
    const result = await this.db
      .prepare("SELECT * FROM workflow_receipts")
      .all<ReceiptRow>();
    return result.results.map(mapReceipt);
  }

  async insertApprovalRequest(record: ApprovalRequestRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO approval_requests (
          approval_id, workflow_id, event_id, approve_token_hash, reject_token_hash,
          status, expires_at, consumed_at, decision, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        record.approval_id,
        record.workflow_id,
        record.event_id,
        record.approve_token_hash,
        record.reject_token_hash,
        record.status,
        record.expires_at,
        record.consumed_at,
        record.decision,
        record.created_at,
      )
      .run();
  }

  async getApprovalRequest(
    approvalId: string,
  ): Promise<ApprovalRequestRecord | null> {
    return (
      (await this.db
        .prepare("SELECT * FROM approval_requests WHERE approval_id = ?")
        .bind(approvalId)
        .first<ApprovalRequestRecord>()) ?? null
    );
  }

  async getApprovalRequestByWorkflowId(
    workflowId: string,
  ): Promise<ApprovalRequestRecord | null> {
    return (
      (await this.db
        .prepare("SELECT * FROM approval_requests WHERE workflow_id = ?")
        .bind(workflowId)
        .first<ApprovalRequestRecord>()) ?? null
    );
  }

  async consumeApprovalRequest(
    approvalId: string,
    decision: ApprovalDecision,
    consumedAt: string,
  ): Promise<"consumed" | "already_consumed" | "missing" | "expired"> {
    const current = await this.getApprovalRequest(approvalId);
    if (!current) {
      return "missing";
    }
    if (current.status === "consumed") {
      return "already_consumed";
    }
    if (
      current.status === "expired" ||
      Date.parse(current.expires_at) <= Date.parse(consumedAt)
    ) {
      await this.db
        .prepare(
          "UPDATE approval_requests SET status = 'expired' WHERE approval_id = ?",
        )
        .bind(approvalId)
        .run();
      return "expired";
    }

    const result = await this.db
      .prepare(
        `UPDATE approval_requests
         SET status = 'consumed', consumed_at = ?, decision = ?
         WHERE approval_id = ? AND status = 'pending'`,
      )
      .bind(consumedAt, decision, approvalId)
      .run();
    if ((result.meta?.changes ?? 0) === 0) {
      return "already_consumed";
    }
    return "consumed";
  }

  async acceptApprovalDecision(input: {
    approvalId: string;
    workflowId: string;
    decision: ApprovalDecision;
    tokenHash: string;
    acceptedAt: string;
  }): Promise<AcceptApprovalResult> {
    const current = await this.getApprovalRequest(input.approvalId);
    const verdict = evaluateApprovalAcceptance({
      record: current,
      workflowId: input.workflowId,
      decision: input.decision,
      tokenHash: input.tokenHash,
      acceptedAt: input.acceptedAt,
    });
    if (verdict === "expired" && current && current.status === "pending") {
      await this.db
        .prepare(
          "UPDATE approval_requests SET status = 'expired' WHERE approval_id = ? AND status = 'pending'",
        )
        .bind(input.approvalId)
        .run();
      return "expired";
    }
    if (verdict !== "accepted") {
      return verdict;
    }
    const result = await this.db
      .prepare(
        `UPDATE approval_requests
         SET status = 'accepted', consumed_at = ?, decision = ?
         WHERE approval_id = ? AND status = 'pending'`,
      )
      .bind(input.acceptedAt, input.decision, input.approvalId)
      .run();
    if ((result.meta?.changes ?? 0) === 0) {
      const raced = await this.getApprovalRequest(input.approvalId);
      return evaluateApprovalAcceptance({
        record: raced,
        workflowId: input.workflowId,
        decision: input.decision,
        tokenHash: input.tokenHash,
        acceptedAt: input.acceptedAt,
      });
    }
    return "accepted";
  }

  async markApprovalDispatchUnknown(approvalId: string): Promise<void> {
    await this.db
      .prepare(
        `UPDATE approval_requests
         SET status = 'dispatch_unknown'
         WHERE approval_id = ? AND status IN ('accepted', 'delivering', 'dispatch_unknown')`,
      )
      .bind(approvalId)
      .run();
  }

  async claimApprovalDelivery(approvalId: string): Promise<boolean> {
    const result = await this.db
      .prepare(
        `UPDATE approval_requests
         SET status = 'delivering'
         WHERE approval_id = ? AND status = 'accepted'`,
      )
      .bind(approvalId)
      .run();
    return (result.meta?.changes ?? 0) === 1;
  }

  async markApprovalDelivered(approvalId: string): Promise<void> {
    await this.db
      .prepare(
        `UPDATE approval_requests
         SET status = 'delivered'
         WHERE approval_id = ? AND status = 'delivering'`,
      )
      .bind(approvalId)
      .run();
  }

  async markApprovalApplied(approvalId: string, appliedAt: string): Promise<void> {
    await this.db
      .prepare(
        `UPDATE approval_requests
         SET status = 'applied', consumed_at = COALESCE(consumed_at, ?)
         WHERE approval_id = ? AND status IN ('accepted', 'delivering', 'delivered', 'dispatch_unknown', 'applied', 'consumed')`,
      )
      .bind(appliedAt, approvalId)
      .run();
  }

  async listApprovalsAwaitingDelivery(): Promise<ApprovalRequestRecord[]> {
    const result = await this.db
      .prepare(
        `SELECT * FROM approval_requests
         WHERE status IN ('accepted', 'dispatch_unknown', 'delivering', 'delivered')`,
      )
      .all<ApprovalRequestRecord>();
    return result.results.filter((record) =>
      isApprovalAwaitingDelivery(record.status),
    );
  }

  async reserveDispatch(
    record: FormalooDispatchRecord,
  ): Promise<"reserved" | "exists"> {
    try {
      await this.db
        .prepare(
          `INSERT INTO formaloo_dispatches (
            operation_key, workspace_id, form_id, operation_kind, logical_identity,
            status, formaloo_record_id, hold_reason, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          record.operation_key,
          record.workspace_id,
          record.form_id,
          record.operation_kind,
          record.logical_identity,
          record.status,
          record.formaloo_record_id,
          record.hold_reason,
          record.created_at,
          record.updated_at,
        )
        .run();
      return "reserved";
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (/UNIQUE|constraint/i.test(message)) {
        return "exists";
      }
      throw error;
    }
  }

  async getDispatch(
    operationKey: string,
  ): Promise<FormalooDispatchRecord | null> {
    return (
      (await this.db
        .prepare("SELECT * FROM formaloo_dispatches WHERE operation_key = ?")
        .bind(operationKey)
        .first<FormalooDispatchRecord>()) ?? null
    );
  }

  async updateDispatch(record: FormalooDispatchRecord): Promise<void> {
    await this.db
      .prepare(
        `UPDATE formaloo_dispatches
         SET status = ?, formaloo_record_id = ?, hold_reason = ?, updated_at = ?
         WHERE operation_key = ?`,
      )
      .bind(
        record.status,
        record.formaloo_record_id,
        record.hold_reason,
        record.updated_at,
        record.operation_key,
      )
      .run();
  }

  async insertReconciliationRun(record: ReconciliationRunRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO reconciliation_runs (
          run_id, started_at, completed_at, status, report_json
        ) VALUES (?, ?, ?, ?, ?)`,
      )
      .bind(
        record.run_id,
        record.started_at,
        record.completed_at,
        record.status,
        record.report_json,
      )
      .run();
  }

  async getLatestReconciliationRun(): Promise<ReconciliationRunRecord | null> {
    return (
      (await this.db
        .prepare(
          "SELECT * FROM reconciliation_runs ORDER BY started_at DESC LIMIT 1",
        )
        .first<ReconciliationRunRecord>()) ?? null
    );
  }

  async listHeldReceipts(): Promise<StoredReceipt[]> {
    const result = await this.db
      .prepare(
        `SELECT * FROM workflow_receipts
         WHERE status IN ('HELD', 'AMBIGUOUS_HOLD', 'DISPATCHING')`,
      )
      .all<ReceiptRow>();
    return result.results.map(mapReceipt);
  }

  async upsertCommercialRecord(record: CommercialRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO commercial_records (
          scope_key, workspace_id, form_id, stage, revision, draft_ref,
          source_revision, contract_ref, service_ref, primary_portal,
          commercial_ready, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(scope_key) DO UPDATE SET
          stage = excluded.stage,
          revision = excluded.revision,
          draft_ref = excluded.draft_ref,
          source_revision = excluded.source_revision,
          contract_ref = excluded.contract_ref,
          service_ref = excluded.service_ref,
          primary_portal = excluded.primary_portal,
          commercial_ready = excluded.commercial_ready,
          updated_at = excluded.updated_at`,
      )
      .bind(
        record.scope_key,
        record.workspace_id,
        record.form_id,
        record.stage,
        record.revision,
        record.draft_ref,
        record.source_revision,
        record.contract_ref,
        record.service_ref,
        record.primary_portal,
        record.commercial_ready ? 1 : 0,
        record.updated_at,
      )
      .run();
  }

  async getCommercialRecord(scopeKey: string): Promise<CommercialRecord | null> {
    const row = await this.db
      .prepare("SELECT * FROM commercial_records WHERE scope_key = ?")
      .bind(scopeKey)
      .first<CommercialRecord & { commercial_ready: number }>();
    return row ? mapCommercial(row) : null;
  }

  async getCommercialRecordByServiceRef(
    serviceRef: string,
  ): Promise<CommercialRecord | null> {
    const row = await this.db
      .prepare("SELECT * FROM commercial_records WHERE service_ref = ?")
      .bind(serviceRef)
      .first<CommercialRecord & { commercial_ready: number }>();
    return row ? mapCommercial(row) : null;
  }

  async upsertWorkflowRun(record: WorkflowRunRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO workflow_runs (
          run_id, workflow_kind, status, idempotency_key, opportunity_ref,
          engagement_ref, payload_json, result_json, created_at, updated_at, completed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(run_id) DO UPDATE SET
          status = excluded.status,
          payload_json = excluded.payload_json,
          result_json = excluded.result_json,
          updated_at = excluded.updated_at,
          completed_at = excluded.completed_at`,
      )
      .bind(
        record.run_id,
        record.workflow_kind,
        record.status,
        record.idempotency_key,
        record.opportunity_ref,
        record.engagement_ref,
        record.payload_json,
        record.result_json,
        record.created_at,
        record.updated_at,
        record.completed_at,
      )
      .run();
  }

  async getWorkflowRun(runId: string): Promise<WorkflowRunRecord | null> {
    return (
      (await this.db
        .prepare("SELECT * FROM workflow_runs WHERE run_id = ?")
        .bind(runId)
        .first<WorkflowRunRecord>()) ?? null
    );
  }

  async getWorkflowRunByIdempotencyKey(
    idempotencyKey: string,
  ): Promise<WorkflowRunRecord | null> {
    return (
      (await this.db
        .prepare("SELECT * FROM workflow_runs WHERE idempotency_key = ?")
        .bind(idempotencyKey)
        .first<WorkflowRunRecord>()) ?? null
    );
  }

  async listWorkflowRuns(): Promise<WorkflowRunRecord[]> {
    const result = await this.db
      .prepare("SELECT * FROM workflow_runs ORDER BY created_at ASC")
      .all<WorkflowRunRecord>();
    return result.results;
  }

  async insertWorkflowStep(
    record: WorkflowStepRecord,
  ): Promise<"inserted" | "duplicate"> {
    try {
      await this.db
        .prepare(
          `INSERT INTO workflow_steps (
            step_id, run_id, step_name, status, detail_json, created_at
          ) VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          record.step_id,
          record.run_id,
          record.step_name,
          record.status,
          record.detail_json,
          record.created_at,
        )
        .run();
      return "inserted";
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (/UNIQUE|constraint/i.test(message)) {
        return "duplicate";
      }
      throw error;
    }
  }

  async listWorkflowSteps(runId: string): Promise<WorkflowStepRecord[]> {
    const result = await this.db
      .prepare(
        "SELECT * FROM workflow_steps WHERE run_id = ? ORDER BY created_at ASC",
      )
      .bind(runId)
      .all<WorkflowStepRecord>();
    return result.results;
  }

  async insertDeadLetter(record: DeadLetterRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO dead_letters (
          dead_letter_id, run_id, workflow_kind, reason, payload_json,
          status, created_at, replayed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        record.dead_letter_id,
        record.run_id,
        record.workflow_kind,
        record.reason,
        record.payload_json,
        record.status,
        record.created_at,
        record.replayed_at,
      )
      .run();
  }

  async getDeadLetter(deadLetterId: string): Promise<DeadLetterRecord | null> {
    return (
      (await this.db
        .prepare("SELECT * FROM dead_letters WHERE dead_letter_id = ?")
        .bind(deadLetterId)
        .first<DeadLetterRecord>()) ?? null
    );
  }

  async listDeadLetters(): Promise<DeadLetterRecord[]> {
    const result = await this.db
      .prepare("SELECT * FROM dead_letters ORDER BY created_at ASC")
      .all<DeadLetterRecord>();
    return result.results;
  }

  async updateDeadLetter(record: DeadLetterRecord): Promise<void> {
    await this.db
      .prepare(
        `UPDATE dead_letters
         SET status = ?, replayed_at = ?, reason = ?
         WHERE dead_letter_id = ?`,
      )
      .bind(record.status, record.replayed_at, record.reason, record.dead_letter_id)
      .run();
  }

  async insertAuditEvent(record: AuditEventRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO audit_events (
          audit_id, run_id, actor, action, detail_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        record.audit_id,
        record.run_id,
        record.actor,
        record.action,
        record.detail_json,
        record.created_at,
      )
      .run();
  }

  async listAuditEvents(runId?: string): Promise<AuditEventRecord[]> {
    if (runId) {
      const result = await this.db
        .prepare(
          "SELECT * FROM audit_events WHERE run_id = ? ORDER BY created_at ASC",
        )
        .bind(runId)
        .all<AuditEventRecord>();
      return result.results;
    }
    const result = await this.db
      .prepare("SELECT * FROM audit_events ORDER BY created_at ASC")
      .all<AuditEventRecord>();
    return result.results;
  }
}

function mapCommercial(
  row: CommercialRecord & { commercial_ready: number | boolean },
): CommercialRecord {
  return {
    ...row,
    commercial_ready: Boolean(row.commercial_ready),
  };
}
