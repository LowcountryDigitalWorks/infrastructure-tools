import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { D1WorkflowStore } from "../src/adapters/d1Store.js";
import { openSqliteDatabase } from "../src/adapters/sqliteStore.js";
import { REQUIRED_TABLES } from "../src/core/types.js";

const migrationsDir = join(dirname(fileURLToPath(import.meta.url)), "../migrations");
const MIGRATIONS = [
  "0001_init.sql",
  "0002_commercial.sql",
  "0003_milestone3.sql",
] as const;

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

function applyMigrations(db: DatabaseSync): void {
  for (const file of MIGRATIONS) {
    db.exec(readFileSync(join(migrationsDir, file), "utf8"));
  }
}

function tableNames(db: DatabaseSync): string[] {
  const rows = db
    .prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .all() as Array<{ name: string }>;
  return rows.map((row) => row.name);
}

describe("D1/SQLite migrations", () => {
  it("applies 0001_init.sql, 0002_commercial.sql, and 0003_milestone3.sql on a fresh database", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ldw-dw-migrate-"));
    tempDirs.push(dir);
    const sqlitePath = join(dir, "fresh.sqlite");
    const store = new D1WorkflowStore(openSqliteDatabase(sqlitePath, migrationsDir));
    const schema = await store.getSchemaStatus();
    expect(schema.ok).toBe(true);
    expect(schema.missing_tables).toEqual([]);
    for (const table of REQUIRED_TABLES) {
      expect(schema.tables).toContain(table);
    }
  });

  it("is idempotent when both migrations are applied twice", () => {
    const db = new DatabaseSync(":memory:");
    applyMigrations(db);
    const first = tableNames(db);
    applyMigrations(db);
    expect(tableNames(db)).toEqual(first);
    expect(first).toEqual([...REQUIRED_TABLES].sort());
  });

  it("enforces unique processed_events and commercial service_ref constraints", () => {
    const db = new DatabaseSync(":memory:");
    applyMigrations(db);
    db.prepare(
      `INSERT INTO processed_events (
        dedupe_key, event_id, idempotency_key, payload_sha256, source,
        workspace_id, form_id, revision, payload_json, received_at, workflow_id, status
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      "dedupe_a",
      "evt_a",
      "idem_a",
      "digest_a",
      "formaloo",
      "rznrlPYZ",
      "piAiLYG1",
      1,
      "{}",
      "2026-12-24T09:00:00.000Z",
      "wf_a",
      "accepted",
    );
    expect(() =>
      db
        .prepare(
          `INSERT INTO processed_events (
            dedupe_key, event_id, idempotency_key, payload_sha256, source,
            workspace_id, form_id, revision, payload_json, received_at, workflow_id, status
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          "dedupe_b",
          "evt_b",
          "idem_a",
          "digest_b",
          "formaloo",
          "rznrlPYZ",
          "piAiLYG1",
          1,
          "{}",
          "2026-12-24T09:00:00.000Z",
          "wf_b",
          "accepted",
        ),
    ).toThrow(/UNIQUE/i);

    db.prepare(
      `INSERT INTO commercial_records (
        scope_key, workspace_id, form_id, stage, revision, service_ref, commercial_ready, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      "test-scope-commercial-a",
      "rznrlPYZ",
      "piAiLYG1",
      "WON",
      4,
      "svc_unique_1",
      0,
      "2026-12-24T09:00:00.000Z",
    );
    expect(() =>
      db
        .prepare(
          `INSERT INTO commercial_records (
            scope_key, workspace_id, form_id, stage, revision, service_ref, commercial_ready, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          "test-scope-commercial-b",
          "rznrlPYZ",
          "piAiLYG1",
          "WON",
          4,
          "svc_unique_1",
          0,
          "2026-12-24T09:00:00.000Z",
        ),
    ).toThrow(/UNIQUE/i);
  });
});
