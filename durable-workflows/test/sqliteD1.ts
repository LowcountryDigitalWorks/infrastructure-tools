import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import { fileURLToPath } from "node:url";
import type {
  D1DatabaseLike,
  D1PreparedStatementLike,
} from "../src/adapters/d1Store.js";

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

export function createSqliteD1(): D1DatabaseLike {
  const db = new DatabaseSync(":memory:");
  const migrationsDir = join(dirname(fileURLToPath(import.meta.url)), "../migrations");
  db.exec(readFileSync(join(migrationsDir, "0001_init.sql"), "utf8"));
  db.exec(readFileSync(join(migrationsDir, "0002_commercial.sql"), "utf8"));
  db.exec(readFileSync(join(migrationsDir, "0003_milestone3.sql"), "utf8"));
  return {
    prepare(query: string) {
      return new SqliteStatement(db, query);
    },
  };
}
