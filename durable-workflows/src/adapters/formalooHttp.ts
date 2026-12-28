import { normalizeFieldMap } from "../core/formalooWebhook.js";
import type {
  FormalooClient,
  FormalooRecord,
  FormalooWriteResult,
} from "../core/types.js";

export interface FormalooHttpConfig {
  baseUrl: string;
  apiKey: string;
  apiToken: string;
  workspaceId: string;
  fetchImpl?: typeof fetch;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (typeof value === "object" && value !== null && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return null;
}

function extractRow(payload: unknown): Record<string, unknown> | null {
  const root = asRecord(payload);
  if (!root) {
    return null;
  }
  const item = asRecord(root.item);
  if (item) {
    return item;
  }
  const data = asRecord(root.data);
  if (data) {
    const row = asRecord(data.row);
    if (row) {
      return row;
    }
    const nestedItem = asRecord(data.item);
    if (nestedItem) {
      return nestedItem;
    }
  }
  const direct = asRecord(root.row);
  if (direct) {
    return direct;
  }
  return root;
}

function rowId(row: Record<string, unknown>): string | null {
  if (typeof row.slug === "string" && row.slug !== "") {
    return row.slug;
  }
  if (typeof row.id === "string" && row.id !== "") {
    return row.id;
  }
  return null;
}

function rowFields(row: Record<string, unknown>): Record<string, unknown> {
  const data = asRecord(row.data);
  if (data) {
    return normalizeFieldMap(data);
  }
  const fields: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(row)) {
    if (
      key === "slug" ||
      key === "id" ||
      key === "created_at" ||
      key === "updated_at" ||
      key === "form" ||
      key === "submit_code" ||
      key === "rendered_data" ||
      key === "readable_data"
    ) {
      continue;
    }
    fields[key] = value;
  }
  return normalizeFieldMap(fields);
}

export class FormalooHttpClient implements FormalooClient {
  private readonly fetchImpl: typeof fetch;

  constructor(private readonly config: FormalooHttpConfig) {
    this.fetchImpl = config.fetchImpl ?? fetch;
  }

  private headers(): HeadersInit {
    return {
      Authorization: `Token ${this.config.apiToken}`,
      "x-api-key": this.config.apiKey,
      "x-workspace": this.config.workspaceId,
      "content-type": "application/json",
    };
  }

  private async request(
    path: string,
    init: RequestInit,
  ): Promise<{ status: number; json: unknown | null; uncertain: boolean }> {
    try {
      const response = await this.fetchImpl(`${this.config.baseUrl}${path}`, {
        ...init,
        headers: this.headers(),
      });
      let json: unknown | null = null;
      try {
        json = (await response.json()) as unknown;
      } catch {
        json = null;
      }
      return {
        status: response.status,
        json,
        uncertain: response.status >= 500 || response.status === 0,
      };
    } catch {
      return { status: 0, json: null, uncertain: true };
    }
  }

  async createRecord(input: {
    formId: string;
    fields: Record<string, unknown>;
  }): Promise<FormalooWriteResult> {
    const result = await this.request(`/v3.0/forms/${input.formId}/rows/`, {
      method: "POST",
      body: JSON.stringify(input.fields),
    });
    if (result.uncertain) {
      return {
        ok: false,
        uncertain: true,
        reason: `create_http_${result.status || "network"}`,
      };
    }
    if (result.status < 200 || result.status >= 300) {
      return {
        ok: false,
        uncertain: result.status >= 500,
        reason: `create_http_${result.status}`,
      };
    }
    const row = extractRow(result.json);
    const id = row ? rowId(row) : null;
    if (!id) {
      return {
        ok: false,
        uncertain: true,
        reason: "create_response_missing_record_id",
      };
    }
    return { ok: true, record_id: id };
  }

  async updateRecord(input: {
    formId: string;
    recordId: string;
    fields: Record<string, unknown>;
  }): Promise<FormalooWriteResult> {
    const result = await this.request(`/v3.0/rows/${input.recordId}/`, {
      method: "PATCH",
      body: JSON.stringify(input.fields),
    });
    if (result.uncertain) {
      return {
        ok: false,
        uncertain: true,
        reason: `update_http_${result.status || "network"}`,
        record_id: input.recordId,
      };
    }
    if (result.status < 200 || result.status >= 300) {
      return {
        ok: false,
        uncertain: result.status >= 500,
        reason: `update_http_${result.status}`,
        record_id: input.recordId,
      };
    }
    return { ok: true, record_id: input.recordId };
  }

  async getRecord(input: {
    formId: string;
    recordId: string;
  }): Promise<FormalooRecord | null> {
    const result = await this.request(`/v3.0/rows/${input.recordId}/`, {
      method: "GET",
    });
    if (result.status === 404) {
      return null;
    }
    if (result.status < 200 || result.status >= 300) {
      throw new Error(`formaloo_get_http_${result.status || "network"}`);
    }
    const row = extractRow(result.json);
    if (!row) {
      return null;
    }
    const id = rowId(row) ?? input.recordId;
    return {
      id,
      form_id: input.formId,
      fields: rowFields(row),
    };
  }

  async listRecords(input: { formId: string }): Promise<FormalooRecord[]> {
    const result = await this.request(`/v3.0/forms/${input.formId}/rows/`, {
      method: "GET",
    });
    if (result.status < 200 || result.status >= 300) {
      throw new Error(`formaloo_list_http_${result.status || "network"}`);
    }
    const root = asRecord(result.json);
    const data = root ? asRecord(root.data) : null;
    const rows = Array.isArray(data?.rows)
      ? (data.rows as Array<Record<string, unknown>>)
      : Array.isArray(root?.rows)
        ? (root.rows as Array<Record<string, unknown>>)
        : Array.isArray(root?.items)
          ? (root.items as Array<Record<string, unknown>>)
          : [];
    return rows.flatMap((row) => {
      const id = rowId(row);
      if (!id) {
        return [];
      }
      return [
        {
          id,
          form_id: input.formId,
          fields: rowFields(row),
        },
      ];
    });
  }
}
