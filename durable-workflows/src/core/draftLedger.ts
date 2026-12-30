import { eligible, type Route } from "./draftReplay";

// D1 and local SQLite share the same atomic uniqueness and compare-and-set predicates.
export const schema =
  "CREATE TABLE IF NOT EXISTS draft_attempts (id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, state TEXT NOT NULL, run TEXT UNIQUE, version TEXT)";
export interface Store {
  change(sql: string, params: string[]): Promise<number>;
  get(
    id: string,
  ): Promise<{
    fingerprint: string;
    state: string;
    run: string | null;
    version: string | null;
  } | null>;
}
export function d1(db: D1Database): Store {
  return {
    async change(sql, args) {
      return (
        await db
          .prepare(sql)
          .bind(...args)
          .run()
      ).meta.changes;
    },
    async get(id) {
      return db
        .prepare(
          "SELECT fingerprint,state,run,version FROM draft_attempts WHERE id=?",
        )
        .bind(id)
        .first();
    },
  };
}
function check(s: string) {
  if (typeof s !== "string" || !s.trim() || s.length > 512)
    throw new Error("missing identity");
}
export async function reserve(
  store: Store,
  id: string,
  fingerprint: string,
  route: Route,
  now: number,
) {
  check(id);
  check(fingerprint);
  if (!eligible(route, now)) return "refused";
  const changed = await store.change(
    "INSERT INTO draft_attempts(id,fingerprint,state) VALUES(?,?,'reserved') ON CONFLICT(id) DO NOTHING",
    [id, fingerprint],
  );
  if (changed === 1) return "dispatch";
  const existing = await store.get(id);
  if (!existing || existing.fingerprint !== fingerprint)
    throw new Error("conflicting intent");
  return existing.state === "verified" ? "already-verified" : "reconcile";
}
export type Receipt =
  | { type: "accepted"; run: string | null }
  | { type: "done"; run: string; version: string }
  | { type: "readback"; run: string; version: string; destination: string }
  | { type: "stop-requested" }
  | { type: "stopped"; run: string; released: boolean };

// Input events must be independently authenticated and bound to this intent by the adapter.
// Duplicate or out-of-order receipts never authorize another start.
export async function record(store: Store, id: string, e: Receipt) {
  check(id);
  if (e.type === "stop-requested")
    return store.change(
      "UPDATE draft_attempts SET state='stopping' WHERE id=? AND state IN ('reserved','running')",
      [id],
    );
  if (e.type === "accepted" && e.run === null) return 0;
  if (!e.run) throw new Error("missing run");
  check(e.run);
  switch (e.type) {
    case "accepted":
      return store.change(
        "UPDATE draft_attempts SET run=?,state=CASE WHEN state='reserved' THEN 'running' ELSE state END WHERE id=? AND run IS NULL AND state IN ('reserved','stopping')",
        [e.run, id],
      );
    case "stopped":
      return e.released === true
        ? store.change(
            "UPDATE draft_attempts SET state='stopped' WHERE id=? AND run=? AND state='stopping'",
            [id, e.run],
          )
        : 0;
    case "done":
      check(e.version);
      return store.change(
        "UPDATE draft_attempts SET version=?,state='awaiting-readback' WHERE id=? AND run=? AND state='running'",
        [e.version, id, e.run],
      );
    case "readback":
      check(e.version);
      if (e.destination !== id) return 0;
      return store.change(
        "UPDATE draft_attempts SET state='verified' WHERE id=? AND run=? AND version=? AND state='awaiting-readback'",
        [id, e.run, e.version],
      );
    default:
      throw new Error("unknown receipt");
  }
}
