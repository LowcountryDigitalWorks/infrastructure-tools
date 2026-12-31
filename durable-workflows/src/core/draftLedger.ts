import { eligible, type Route, type Binding } from "./draftReplay";

// Disposable pilot schema v2. No binding, deployment or migration of an existing database.
export const schema = `CREATE TABLE IF NOT EXISTS draft_attempts (
 id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, state TEXT NOT NULL,
 provider TEXT NOT NULL, model TEXT NOT NULL, executor TEXT NOT NULL,
 routeId TEXT NOT NULL, reservationId TEXT NOT NULL UNIQUE,
 expires INTEGER NOT NULL, destination TEXT NOT NULL, run TEXT, version TEXT,
 UNIQUE(provider,run)
)`;
type Row = Binding & {
  fingerprint: string;
  state: string;
  run: string | null;
  version: string | null;
  expires: number;
  destination: string;
};
export interface Store {
  change(sql: string, params: (string | number)[]): Promise<number>;
  get(id: string): Promise<Row | null>;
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
        .prepare("SELECT * FROM draft_attempts WHERE id=?")
        .bind(id)
        .first<Row>();
    },
  };
}
function check(s: string) {
  if (typeof s !== "string" || !s || s.trim() !== s || s.length > 512)
    throw new Error("missing identity");
}
function fields(b: Binding) {
  const values = [b.provider, b.model, b.executor, b.routeId, b.reservationId];
  values.forEach(check);
  return values;
}
const matches =
  "provider=? AND model=? AND executor=? AND routeId=? AND reservationId=?";
function sameGrant(a: Route, b: Route) {
  return (
    a.expires === b.expires && fields(a).every((v, i) => v === fields(b)[i])
  );
}
function stateOf(row: Row | null) {
  if (row?.state === "verified") return "already-verified";
  if (row?.state === "stopped") return "stopped";
  if (row?.state === "refused") return "refused";
  return "reconcile";
}

export async function reserve(
  store: Store,
  id: string,
  fingerprint: string,
  route: Route,
  now: number,
  destination: string,
) {
  check(id);
  check(fingerprint);
  check(destination);
  if (id === destination) throw new Error("independent destination required");
  if (!eligible(route, now)) return "refused";
  const changed = await store.change(
    "INSERT INTO draft_attempts(id,fingerprint,provider,model,executor,routeId,reservationId,expires,destination,state) VALUES(?,?,?,?,?,?,?,?,?,'reserved') ON CONFLICT DO NOTHING",
    [id, fingerprint, ...fields(route), route.expires, destination],
  );
  if (changed === 1) return "reserved";
  const existing = await store.get(id);
  if (!existing) return "refused"; // another intent owns the grant
  if (
    existing.fingerprint !== fingerprint ||
    existing.destination !== destination ||
    existing.expires !== route.expires ||
    fields(existing).some((v, i) => v !== fields(route)[i])
  )
    throw new Error("conflicting intent");
  return stateOf(existing);
}

export interface GrantCheck {
  clock: () => number;
  authority: () => Route | null;
}
export async function reserveAndStart<T>(
  store: Store,
  id: string,
  route: Route,
  fingerprint: string,
  destination: string,
  admitted: number,
  guard: GrantCheck,
  start: () => Promise<T>,
) {
  const gate = await reserve(
    store,
    id,
    fingerprint,
    route,
    admitted,
    destination,
  );
  if (gate !== "reserved") return gate;
  const fresh = (lower: number) => {
    const current = guard.authority();
    const now = guard.clock();
    return now >= lower &&
      current &&
      eligible(current, now) &&
      sameGrant(route, current)
      ? now
      : null;
  };
  // Only the insertion winner enters here. The grant is single-use and its identity is immutable.
  // Cancellation and dispatch contend for the very same reserved row.
  const where =
    "id=? AND " +
    matches +
    " AND expires=? AND fingerprint=? AND destination=?";
  const scope = [id, ...fields(route), route.expires, fingerprint, destination];
  const before = fresh(admitted);
  if (before === null) {
    await store.change(
      "UPDATE draft_attempts SET state='refused' WHERE " +
        where +
        " AND state='reserved'",
      scope,
    );
    return stateOf(await store.get(id));
  }
  const won = await store.change(
    "UPDATE draft_attempts SET state='dispatching' WHERE " +
      where +
      " AND state='reserved' AND expires>?",
    [...scope, before],
  );
  if (won !== 1) return stateOf(await store.get(id));
  // A stop after this CAS is post-admission. A stale grant after the await still cannot fire.
  if (fresh(before) === null) {
    await store.change(
      "UPDATE draft_attempts SET state=CASE WHEN state='stopping' THEN 'stopped' ELSE 'refused' END WHERE " +
        where +
        " AND state IN ('dispatching','stopping') AND run IS NULL",
      scope,
    );
    return stateOf(await store.get(id));
  }
  // No await, read, callback or rescheduling between final authorization and start.
  // Once start is invoked, even a throw leaves a durable, non-resumable attempt.
  return { ack: await start() };
}

export type Receipt =
  | { type: "stop-requested" }
  | ({ binding: Binding } & (
      | { type: "accepted"; run: string | null }
      | { type: "done"; run: string; version: string }
      | { type: "readback"; run: string; version: string; destination: string }
      | { type: "stopped"; run: string; released: boolean }
    ));

// The caller authenticates origin. Each independent receipt must match the persisted grant.
export async function record(store: Store, id: string, e: Receipt) {
  check(id);
  if (e.type === "stop-requested")
    return store.change(
      "UPDATE draft_attempts SET state=CASE WHEN state='reserved' THEN 'stopped' ELSE 'stopping' END WHERE id=? AND state IN ('reserved','dispatching','running')",
      [id],
    );
  if (e.type === "accepted" && e.run === null) return 0;
  if (!e.run) throw new Error("missing run");
  check(e.run);
  const where = "id=? AND " + matches;
  const args = [id, ...fields(e.binding)];
  switch (e.type) {
    case "accepted":
      return store.change(
        "UPDATE draft_attempts SET run=?,state=CASE WHEN state='dispatching' THEN 'running' ELSE state END WHERE " +
          where +
          " AND run IS NULL AND state IN ('dispatching','stopping') AND NOT EXISTS (SELECT 1 FROM draft_attempts WHERE provider=? AND run=?)",
        [e.run, ...args, e.binding.provider, e.run],
      );
    case "stopped":
      return e.released === true
        ? store.change(
            "UPDATE draft_attempts SET state='stopped' WHERE " +
              where +
              " AND run=? AND state='stopping'",
            [...args, e.run],
          )
        : 0;
    case "done":
      check(e.version);
      return store.change(
        "UPDATE draft_attempts SET version=?,state='awaiting-readback' WHERE " +
          where +
          " AND run=? AND state='running'",
        [e.version, ...args, e.run],
      );
    case "readback":
      check(e.version);
      check(e.destination);
      return store.change(
        "UPDATE draft_attempts SET state='verified' WHERE " +
          where +
          " AND run=? AND version=? AND destination=? AND state='awaiting-readback'",
        [...args, e.run, e.version, e.destination],
      );
    default:
      throw new Error("unknown receipt");
  }
}
