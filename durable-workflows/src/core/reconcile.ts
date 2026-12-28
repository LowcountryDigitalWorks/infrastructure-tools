import { fieldsMatch } from "./formalooGatekeeper.js";
import type {
  FormalooClient,
  FormalooRecord,
  StoredReceipt,
  WorkflowStore,
} from "./types.js";

export interface FieldMismatch {
  receipt_id: string;
  workflow_id: string;
  formaloo_record_id: string;
  mismatches: string[];
}

export interface DriftReport {
  run_id: string;
  started_at: string;
  completed_at: string;
  checked_receipts: number;
  missing_records: Array<{
    receipt_id: string;
    workflow_id: string;
    formaloo_record_id: string;
  }>;
  field_mismatches: FieldMismatch[];
  unverified_writes: Array<{
    receipt_id: string;
    workflow_id: string;
    status: string;
    formaloo_record_id: string | null;
    ambiguous_hold_reason: string | null;
  }>;
}

export interface ReconcileDeps {
  store: WorkflowStore;
  formaloo: FormalooClient;
  nowIso?: () => string;
  runId?: string;
}

function parseExpectedFields(
  receipt: StoredReceipt,
): Record<string, unknown> | null {
  if (!receipt.expected_fields_json) {
    return null;
  }
  try {
    const parsed = JSON.parse(receipt.expected_fields_json) as unknown;
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

function indexRecords(records: FormalooRecord[]): Map<string, FormalooRecord> {
  const map = new Map<string, FormalooRecord>();
  for (const record of records) {
    map.set(record.id, record);
  }
  return map;
}

export async function reconcileD1AgainstFormaloo(
  deps: ReconcileDeps,
  formId: string,
): Promise<DriftReport> {
  const startedAt = deps.nowIso?.() ?? new Date().toISOString();
  const runId = deps.runId ?? `recon_${crypto.randomUUID().replaceAll("-", "")}`;
  const receipts = await deps.store.listReceipts();
  const liveRecords = await deps.formaloo.listRecords({ formId });
  const byId = indexRecords(liveRecords);

  const missing_records: DriftReport["missing_records"] = [];
  const field_mismatches: FieldMismatch[] = [];
  const unverified_writes: DriftReport["unverified_writes"] = [];

  for (const receipt of receipts) {
    const unverified =
      receipt.status === "AMBIGUOUS_HOLD" ||
      receipt.status === "HELD" ||
      receipt.status === "DISPATCHING" ||
      (receipt.formaloo_record_id !== null && !receipt.readback_verified) ||
      (receipt.status === "COMPLETED" && !receipt.readback_verified);

    if (unverified) {
      unverified_writes.push({
        receipt_id: receipt.receipt_id,
        workflow_id: receipt.workflow_id,
        status: receipt.status,
        formaloo_record_id: receipt.formaloo_record_id,
        ambiguous_hold_reason: receipt.ambiguous_hold_reason,
      });
    }

    if (receipt.status !== "COMPLETED" || receipt.formaloo_record_id === null) {
      continue;
    }

    const live = byId.get(receipt.formaloo_record_id);
    if (!live) {
      missing_records.push({
        receipt_id: receipt.receipt_id,
        workflow_id: receipt.workflow_id,
        formaloo_record_id: receipt.formaloo_record_id,
      });
      continue;
    }

    const expected = parseExpectedFields(receipt);
    if (expected) {
      const match = fieldsMatch(expected, live.fields);
      if (!match.ok) {
        field_mismatches.push({
          receipt_id: receipt.receipt_id,
          workflow_id: receipt.workflow_id,
          formaloo_record_id: receipt.formaloo_record_id,
          mismatches: match.mismatches,
        });
      }
    }
  }

  const completedAt = deps.nowIso?.() ?? new Date().toISOString();
  const report: DriftReport = {
    run_id: runId,
    started_at: startedAt,
    completed_at: completedAt,
    checked_receipts: receipts.length,
    missing_records,
    field_mismatches,
    unverified_writes,
  };

  await deps.store.insertReconciliationRun({
    run_id: runId,
    started_at: startedAt,
    completed_at: completedAt,
    status: "completed",
    report_json: JSON.stringify(report),
  });

  return report;
}
