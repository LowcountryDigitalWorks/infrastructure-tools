import {
  collect,
  type Plan,
  type Route,
  type Source,
  type Binding,
} from "./draftReplay";
import {
  record,
  reserveAndStart,
  type Store,
  type GrantCheck,
} from "./draftLedger";

// Synthetic only. The adapter must authenticate returned bindings independently.
export interface Pilot extends GrantCheck {
  store: Store;
  source: Source;
  route: Route;
  destination: string;
  fire: (request: {
    key: string;
    instructions: string;
    data: string;
    route: Route;
    destination: string;
  }) => Promise<{ status: number; run: string | null; binding?: Binding }>;
}
export async function draft(plan: Plan, prior: string, p: Pilot) {
  const { store, clock, authority, destination, fire, source } = p;
  const scope = structuredClone(plan);
  const route = structuredClone(p.route);
  const admitted = clock();
  const { key, instructions, data } = await collect(
    scope,
    admitted,
    prior,
    source,
  );
  const bytes = new TextEncoder().encode(JSON.stringify([instructions, data]));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const fingerprint = Array.from(new Uint8Array(digest), (x) =>
    x.toString(16).padStart(2, "0"),
  ).join("");
  const request = {
    key,
    instructions,
    data,
    route: structuredClone(route),
    destination,
  };
  const result = await reserveAndStart(
    store,
    key,
    route,
    fingerprint,
    destination,
    admitted,
    { clock, authority },
    () => fire(request),
  );
  if (typeof result === "string") return result;
  const { ack } = result;
  if (![200, 202].includes(ack.status) || !ack.run) return "reconcile";
  if (!ack.binding) return "ack-conflict";
  const changed = await record(store, key, {
    type: "accepted",
    run: ack.run,
    binding: ack.binding,
  });
  return changed === 1 ? "reconcile" : "ack-conflict";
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
