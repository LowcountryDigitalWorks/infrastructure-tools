import { collect, type Plan, type Route, type Source } from "./draftReplay";
import { record, reserve, type Store } from "./draftLedger";

// No network binding. Only pass trusted adapter results here. The caller owns the route
// reservation, source authorization, authentication and independent readback.
export interface Pilot {
  store: Store;
  clock: () => number;
  source: Source;
  route: Route;
  fire: (request: {
    key: string;
    instructions: string;
    data: string;
    route: Route;
  }) => Promise<{ status: number; run: string | null }>;
}
export async function draft(plan: Plan, prior: string, p: Pilot) {
  const scope = structuredClone(plan);
  const route = structuredClone(p.route);
  const { key, instructions, data } = await collect(
    scope,
    p.clock(),
    prior,
    p.source,
  );
  const bytes = new TextEncoder().encode(JSON.stringify([instructions, data]));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const fingerprint = Array.from(new Uint8Array(digest), (x) =>
    x.toString(16).padStart(2, "0"),
  ).join("");
  const gate = await reserve(p.store, key, fingerprint, route, p.clock());
  if (gate !== "dispatch") return gate;
  // A crash or ambiguous POST leaves the unique intent reserved for reconciliation.
  const ack = await p.fire({ key, instructions, data, route });
  if (![200, 202].includes(ack.status) || !ack.run) return "reconcile";
  await record(p.store, key, { type: "accepted", run: ack.run });
  return "reconcile";
}

export interface MemoryRef {
  scope: string;
  purpose: string;
  source: "github" | "gitbook";
  record: string;
  version: string;
  observed: number;
  expires: number;
  fact: string;
}
// Retrieval is scoped to the caller's independently authorized source list.
// Distinct live versions for the same record require reconciliation.
export function context(
  records: MemoryRef[],
  scope: string,
  purpose: string,
  allow: ReadonlySet<string>,
  now: number,
) {
  const selected = new Map<string, MemoryRef>();
  if (!Number.isSafeInteger(now) || !scope.trim() || !purpose.trim())
    throw new Error("missing context scope");
  for (const x of records) {
    if (
      x.scope !== scope ||
      x.purpose !== purpose ||
      !["github", "gitbook"].includes(x.source) ||
      !Number.isSafeInteger(x.observed) ||
      !Number.isSafeInteger(x.expires) ||
      x.observed > now ||
      x.expires <= now ||
      !x.record.trim() ||
      !x.version.trim() ||
      !x.fact.trim()
    )
      continue;
    const key = x.source + ":" + x.record;
    if (!allow.has(key)) continue;
    const prev = selected.get(key);
    if (prev && (prev.version !== x.version || prev.fact !== x.fact))
      throw new Error("conflicting context");
    if (!prev || x.observed > prev.observed) selected.set(key, x);
  }
  return [...selected.keys()].sort().map((k) => selected.get(k)!);
}
