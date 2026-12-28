import {
  LAB_OPERATION_FIELD_ALIAS,
  LAB_OPERATION_FIELD_MAX_LENGTH,
  LAB_OPERATION_FIELD_SLUG,
  deriveOperationKey,
  isOperationKey,
} from "./operationKey.js";
import type {
  FormalooClient,
  FormalooDispatchRecord,
  FormalooRecord,
  FormalooWriteResult,
  WorkflowStore,
} from "./types.js";

export type GatekeeperOperation = "create" | "update";

export interface GatekeeperRequest {
  operation: GatekeeperOperation;
  workspaceId: string;
  formId: string;
  recordId?: string;
  fields: Record<string, unknown>;
  logicalIdentity?: string;
  nowIso?: string;
}

export type GatekeeperResult =
  | {
      status: "VERIFIED";
      formaloo_record_id: string;
      readback_verified: true;
      record: FormalooRecord;
      operation_key: string;
    }
  | {
      status: "HELD";
      formaloo_record_id: string | null;
      readback_verified: false;
      ambiguous_hold_reason: string;
      operation_key: string | null;
    };

export interface GatekeeperDeps {
  client: FormalooClient;
  store: WorkflowStore;
}

function valuesEqual(expected: unknown, actual: unknown): boolean {
  if (expected === actual) {
    return true;
  }
  if (typeof expected === "string" && typeof actual === "string") {
    return expected === actual;
  }
  return JSON.stringify(expected) === JSON.stringify(actual);
}

export function fieldsMatch(
  expected: Record<string, unknown>,
  actual: Record<string, unknown>,
): { ok: true } | { ok: false; mismatches: string[] } {
  const mismatches: string[] = [];
  for (const [key, value] of Object.entries(expected)) {
    if (!valuesEqual(value, actual[key])) {
      mismatches.push(key);
    }
  }
  return mismatches.length === 0 ? { ok: true } : { ok: false, mismatches };
}

export function readOperationIdentity(
  fields: Record<string, unknown>,
): string | null {
  const raw =
    fields[LAB_OPERATION_FIELD_SLUG] ?? fields[LAB_OPERATION_FIELD_ALIAS];
  if (typeof raw !== "string") {
    return null;
  }
  const trimmed = raw.trim();
  if (
    trimmed.length < 1 ||
    trimmed.length > LAB_OPERATION_FIELD_MAX_LENGTH
  ) {
    return null;
  }
  return trimmed;
}

function hold(
  reason: string,
  operationKey: string | null,
  recordId: string | null,
): GatekeeperResult {
  return {
    status: "HELD",
    formaloo_record_id: recordId,
    readback_verified: false,
    ambiguous_hold_reason: reason,
    operation_key: operationKey,
  };
}

async function persistDispatch(
  store: WorkflowStore,
  current: FormalooDispatchRecord,
  status: FormalooDispatchRecord["status"],
  recordId: string | null,
  reason: string | null,
  nowIso: string,
): Promise<void> {
  await store.updateDispatch({
    ...current,
    status,
    formaloo_record_id: recordId,
    hold_reason: reason,
    updated_at: nowIso,
  });
}

async function performWrite(
  client: FormalooClient,
  request: GatekeeperRequest,
): Promise<FormalooWriteResult> {
  try {
    if (request.operation === "create") {
      return await client.createRecord({
        formId: request.formId,
        fields: request.fields,
      });
    }
    if (!request.recordId) {
      return {
        ok: false,
        uncertain: false,
        reason: "update_missing_record_id",
      };
    }
    return await client.updateRecord({
      formId: request.formId,
      recordId: request.recordId,
      fields: request.fields,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : "write_threw";
    return {
      ok: false,
      uncertain: true,
      reason: `write_threw:${message}`,
      ...(request.recordId ? { record_id: request.recordId } : {}),
    };
  }
}

async function readBack(
  client: FormalooClient,
  formId: string,
  recordId: string,
): Promise<{ ok: true; record: FormalooRecord } | { ok: false; reason: string }> {
  try {
    const record = await client.getRecord({ formId, recordId });
    if (record === null) {
      return { ok: false, reason: "readback_missing_record" };
    }
    return { ok: true, record };
  } catch (error) {
    const message = error instanceof Error ? error.message : "readback_threw";
    return { ok: false, reason: `readback_threw:${message}` };
  }
}

/**
 * Single LDW write-gatekeeper.
 * Reserves DISPATCHING in D1 before any Formaloo create.
 * Performs exactly one write, then mandatory GET /v3.0/rows/{rowSlug}/ read-back.
 * Ambiguous/timeout/5xx becomes HELD. Never retries the write.
 * PATCH is skipped when the live row already matches (replay no-op).
 */
export async function writeAndVerifyFormalooRecord(
  deps: GatekeeperDeps,
  request: GatekeeperRequest,
): Promise<GatekeeperResult> {
  const nowIso = request.nowIso ?? new Date().toISOString();
  const identity =
    request.logicalIdentity ?? readOperationIdentity(request.fields);
  if (!identity) {
    return hold("missing_operation_ref", null, request.recordId ?? null);
  }
  if (!isOperationKey(identity) && identity.length > LAB_OPERATION_FIELD_MAX_LENGTH) {
    return hold("invalid_operation_ref", null, request.recordId ?? null);
  }

  const operationKey = isOperationKey(identity)
    ? identity
    : await deriveOperationKey({
        workspace: request.workspaceId,
        form: request.formId,
        operationKind: request.operation,
        logicalIdentity: identity,
      });

  const fields = {
    ...request.fields,
    [LAB_OPERATION_FIELD_SLUG]: operationKey,
    [LAB_OPERATION_FIELD_ALIAS]: operationKey,
  };

  if (request.operation === "update" && request.recordId) {
    const existing = await readBack(deps.client, request.formId, request.recordId);
    if (existing.ok && fieldsMatch(fields, existing.record.fields).ok) {
      return {
        status: "VERIFIED",
        formaloo_record_id: request.recordId,
        readback_verified: true,
        record: existing.record,
        operation_key: operationKey,
      };
    }
  }

  const reserved = await deps.store.reserveDispatch({
    operation_key: operationKey,
    workspace_id: request.workspaceId,
    form_id: request.formId,
    operation_kind: request.operation,
    logical_identity: identity,
    status: "DISPATCHING",
    formaloo_record_id: request.recordId ?? null,
    hold_reason: null,
    created_at: nowIso,
    updated_at: nowIso,
  });

  const current = await deps.store.getDispatch(operationKey);
  if (!current) {
    return hold("dispatch_reservation_missing", operationKey, null);
  }

  if (reserved === "exists") {
    if (current.status === "VERIFIED" && current.formaloo_record_id) {
      const read = await readBack(
        deps.client,
        request.formId,
        current.formaloo_record_id,
      );
      if (read.ok && fieldsMatch(fields, read.record.fields).ok) {
        return {
          status: "VERIFIED",
          formaloo_record_id: current.formaloo_record_id,
          readback_verified: true,
          record: read.record,
          operation_key: operationKey,
        };
      }
    }
    return hold(
      `dispatch_replay_held:${current.status}`,
      operationKey,
      current.formaloo_record_id,
    );
  }

  const write = await performWrite(deps.client, { ...request, fields });
  const recordId =
    write.ok === true
      ? write.record_id
      : (write.record_id ?? request.recordId ?? null);

  if (!write.ok && write.uncertain) {
    await persistDispatch(
      deps.store,
      current,
      "HELD",
      recordId,
      write.reason,
      nowIso,
    );
    if (recordId) {
      const read = await readBack(deps.client, request.formId, recordId);
      if (!read.ok) {
        return hold(
          `uncertain_write_and_${read.reason}`,
          operationKey,
          recordId,
        );
      }
    }
    return hold(`uncertain_write:${write.reason}`, operationKey, recordId);
  }

  if (!write.ok) {
    await persistDispatch(
      deps.store,
      current,
      "HELD",
      recordId,
      write.reason,
      nowIso,
    );
    return hold(`write_rejected:${write.reason}`, operationKey, recordId);
  }

  if (recordId === null) {
    await persistDispatch(
      deps.store,
      current,
      "HELD",
      null,
      "write_succeeded_without_record_id",
      nowIso,
    );
    return hold("write_succeeded_without_record_id", operationKey, null);
  }

  const read = await readBack(deps.client, request.formId, recordId);
  if (!read.ok) {
    await persistDispatch(
      deps.store,
      current,
      "HELD",
      recordId,
      read.reason,
      nowIso,
    );
    return hold(`write_ok_but_${read.reason}`, operationKey, recordId);
  }

  const match = fieldsMatch(fields, read.record.fields);
  if (!match.ok) {
    const reason = `readback_field_mismatch:${match.mismatches.join(",")}`;
    await persistDispatch(deps.store, current, "HELD", recordId, reason, nowIso);
    return hold(reason, operationKey, recordId);
  }

  await persistDispatch(
    deps.store,
    current,
    "VERIFIED",
    recordId,
    null,
    nowIso,
  );
  return {
    status: "VERIFIED",
    formaloo_record_id: recordId,
    readback_verified: true,
    record: read.record,
    operation_key: operationKey,
  };
}
