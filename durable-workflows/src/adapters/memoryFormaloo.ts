import type {
  FormalooClient,
  FormalooRecord,
  FormalooWriteResult,
} from "../core/types.js";

export class MemoryFormalooClient implements FormalooClient {
  readonly records = new Map<string, FormalooRecord>();
  createCalls = 0;
  updateCalls = 0;
  getCalls = 0;
  failNextCreate: "throw" | "uncertain" | "half_mismatch" | null = null;
  failNextGet = false;

  async createRecord(input: {
    formId: string;
    fields: Record<string, unknown>;
  }): Promise<FormalooWriteResult> {
    this.createCalls += 1;
    const id = `row_${this.createCalls}`;
    if (this.failNextCreate === "throw") {
      this.failNextCreate = null;
      this.records.set(id, {
        id,
        form_id: input.formId,
        fields: { ...input.fields },
      });
      throw new Error("formaloo_timeout_after_write");
    }
    if (this.failNextCreate === "uncertain") {
      this.failNextCreate = null;
      this.records.set(id, {
        id,
        form_id: input.formId,
        fields: { ...input.fields },
      });
      return {
        ok: false,
        uncertain: true,
        reason: "create_http_500",
        record_id: id,
      };
    }
    const storedFields =
      this.failNextCreate === "half_mismatch"
        ? { ...input.fields, summary: "CORRUPTED" }
        : { ...input.fields };
    this.failNextCreate = null;
    this.records.set(id, {
      id,
      form_id: input.formId,
      fields: storedFields,
    });
    return { ok: true, record_id: id };
  }

  async updateRecord(input: {
    formId: string;
    recordId: string;
    fields: Record<string, unknown>;
  }): Promise<FormalooWriteResult> {
    this.updateCalls += 1;
    const existing = this.records.get(input.recordId);
    if (!existing) {
      return {
        ok: false,
        uncertain: false,
        reason: "missing",
        record_id: input.recordId,
      };
    }
    this.records.set(input.recordId, {
      id: input.recordId,
      form_id: input.formId,
      fields: { ...existing.fields, ...input.fields },
    });
    return { ok: true, record_id: input.recordId };
  }

  async getRecord(input: {
    formId: string;
    recordId: string;
  }): Promise<FormalooRecord | null> {
    this.getCalls += 1;
    if (this.failNextGet) {
      this.failNextGet = false;
      throw new Error("formaloo_readback_failed");
    }
    const record = this.records.get(input.recordId);
    if (!record || record.form_id !== input.formId) {
      return null;
    }
    return record;
  }

  async listRecords(input: { formId: string }): Promise<FormalooRecord[]> {
    return [...this.records.values()].filter(
      (record) => record.form_id === input.formId,
    );
  }
}
