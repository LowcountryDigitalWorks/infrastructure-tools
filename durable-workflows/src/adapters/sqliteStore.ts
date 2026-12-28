import { mkdirSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import { fileURLToPath } from "node:url";
import {
  D1WorkflowStore,
  type D1DatabaseLike,
  type D1PreparedStatementLike,
} from "./d1Store.js";

class SqliteStatement implements D1PreparedStatementLike {
  private bound: unknown[] = [];

  constructor(
    private readonly db: DatabaseSync,
    private readonly sql: string,
  ) {}

  bind(...values: unknown[]): D1PreparedStatementLike {
    this.bound = values;
    return this;
  }

  async first<T = Record<string, unknown>>(): Promise<T | null> {
    const stmt = this.db.prepare(this.sql);
    const row = stmt.get(...(this.bound as SQLInputValue[])) as T | undefined;
    return row ?? null;
  }

  async run(): Promise<{ success: boolean; meta?: { changes?: number } }> {
    const stmt = this.db.prepare(this.sql);
    const result = stmt.run(...(this.bound as SQLInputValue[]));
    return { success: true, meta: { changes: Number(result.changes) } };
  }

  async all<T = Record<string, unknown>>(): Promise<{ results: T[] }> {
    const stmt = this.db.prepare(this.sql);
    const results = stmt.all(...(this.bound as SQLInputValue[])) as T[];
    return { results };
  }
}

export function defaultMigrationsDir(): string {
  return join(dirname(fileURLToPath(import.meta.url)), "../../migrations");
}

export function openSqliteDatabase(
  sqlitePath: string,
  migrationsDir = defaultMigrationsDir(),
): D1DatabaseLike {
  if (sqlitePath !== ":memory:") {
    mkdirSync(dirname(sqlitePath), { recursive: true });
  }
  const db = new DatabaseSync(sqlitePath);
  const files = readdirSync(migrationsDir)
    .filter((name) => name.endsWith(".sql"))
    .sort();
  for (const file of files) {
    db.exec(readFileSync(join(migrationsDir, file), "utf8"));
  }
  return {
    prepare(query: string) {
      return new SqliteStatement(db, query);
    },
  };
}

export function openSqliteStore(
  sqlitePath: string,
  migrationsDir = defaultMigrationsDir(),
): D1WorkflowStore {
  return new D1WorkflowStore(openSqliteDatabase(sqlitePath, migrationsDir));
}
