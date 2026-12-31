import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, expect } from "vitest";
import { schema, record, reserve, type Store } from "../src/core/draftLedger";
import {
  collect,
  usage,
  labIntake,
  intent,
  briefs,
  type Route,
  type DraftKind,
} from "../src/core/draftReplay";
import {
  context,
  draft,
  type Pilot,
  type MemoryRef,
} from "../src/core/draftPilot";
function open(path = ":memory:") {
  const db = new DatabaseSync(path);
  db.exec(schema);
  const store: Store = {
    async change(sql, p) {
      return Number(db.prepare(sql).run(...p).changes);
    },
    async get(id) {
      return (db.prepare("SELECT * FROM draft_attempts WHERE id=?").get(id) ??
        null) as Awaited<ReturnType<Store["get"]>>;
    },
  };
  return { store, close: () => db.close() };
}
const route: Route = {
  provider: "synthetic",
  routeId: "route-1",
  executor: "test-worker",
  reservationId: "lease-1",
  model: "fixture",
  admission: "included",
  remaining: 1,
  expires: 400,
  paidFallback: false,
};
const destination = "artifact-42";
const authority = () => route;
const row = { id: "op-1", rev: "1", arrival: 100, detail: "fictional intake" };
const plan = labIntake(
  { operation_ref: "op-1", account: "example", service: "site" },
  100,
  200,
);
const key = intent(plan);
const read: Pilot["source"] = async (_source, cursor) => ({
  cursor,
  next: null,
  rows: [row],
});
const ack = { binding: route, type: "accepted" as const, run: "run-1" };
const done = {
  binding: route,
  type: "done" as const,
  run: "run-1",
  version: "v1",
};
const proof = {
  type: "readback" as const,
  run: "run-1",
  version: "v1",
  binding: route,
  destination,
};
test("one draft under a race, status and matching readback required after a restart", async () => {
  const dir = mkdtempSync(join(tmpdir(), "draft-pilot-"));
  let db = open(join(dir, "journal.db"));
  try {
    let starts = 0;
    const pilot: Pilot = {
      store: db.store,
      clock: () => 201,
      destination,
      authority,
      source: read,
      route,
      fire: async () => {
        starts++;
        return { status: 202, run: "run-1", binding: route };
      },
    };
    await Promise.all([
      draft(plan, "prior", pilot),
      draft(plan, "prior", pilot),
    ]);
    expect(starts).toBe(1);
    db.close();
    db = open(join(dir, "journal.db"));
    const { store } = db;
    pilot.store = store;
    expect(await draft(plan, "prior", pilot)).toBe("reconcile");
    expect(await record(store, key, proof)).toBe(0);
    expect(await record(store, key, { ...done, run: "other" })).toBe(0);
    expect(await record(store, key, done)).toBe(1);
    expect(await record(store, key, done)).toBe(0);
    expect(await record(store, key, { ...proof, version: "v0" })).toBe(0);
    expect(await record(store, key, { ...proof, destination: "other" })).toBe(
      0,
    );
    expect((await store.get(key))?.state).toBe("awaiting-readback");
    expect(await record(store, key, proof)).toBe(1);
    expect(await draft(plan, "prior", pilot)).toBe("already-verified");
    await expect(draft(plan, "changed", pilot)).rejects.toThrow(
      "conflicting intent",
    );
    expect(starts).toBe(1);
  } finally {
    db.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
test.each(["timeout", "held", "duplicate"])(
  "Paperclip-style trigger %s cannot certify or restart a job",
  async (mode) => {
    const db = open();
    try {
      let starts = 0;
      const pilot: Pilot = {
        store: db.store,
        clock: () => 201,
        destination,
        authority,
        source: read,
        route,
        fire: async () => {
          starts++;
          if (mode === "timeout") throw new Error("timeout");
          return { status: mode === "held" ? 202 : 200, run: null };
        },
      };
      if (mode === "timeout")
        await expect(draft(plan, "prior", pilot)).rejects.toThrow("timeout");
      else expect(await draft(plan, "prior", pilot)).toBe("reconcile");
      expect(await draft(plan, "prior", pilot)).toBe("reconcile");
      expect(starts).toBe(1);
      expect((await db.store.get(key))?.state).toBe("dispatching");
    } finally {
      db.close();
    }
  },
);
test("a stop requires independent release, including a late run ID", async () => {
  const { store, close } = open();
  try {
    const pilot = {
      store,
      route,
      destination,
      authority,
      clock: () => 201,
      source: read,
      fire: async () => ({ status: 202, run: null }),
    };
    await draft(plan, "prior", pilot);
    await record(store, key, { type: "stop-requested" });
    await record(store, key, ack);
    expect(await record(store, key, done)).toBe(0);
    expect(
      await record(store, key, {
        type: "stopped",
        binding: route,
        run: "run-1",
        released: false,
      }),
    ).toBe(0);
    expect((await store.get(key))?.state).toBe("stopping");
    expect(
      await record(store, key, {
        type: "stopped",
        binding: route,
        run: "run-1",
        released: true,
      }),
    ).toBe(1);
    expect(await draft(plan, "prior", pilot)).toBe("stopped");
  } finally {
    close();
  }
});
test("closed route defaults and attempts", async () => {
  const db = open();
  try {
    for (const change of [
      { admission: "unknown" },
      { admission: "metered" },
      { paidFallback: true },
      { remaining: 0 },
      { remaining: null },
      { expires: 201 },
    ] as const) {
      const pilot: Pilot = {
        store: db.store,
        clock: () => 201,
        destination,
        authority,
        source: read,
        route: { ...route, ...change },
        fire: async () => {
          throw new Error("unexpected start");
        },
      };
      expect(await draft(plan, "prior", pilot)).toBe("refused");
    }
    expect(await db.store.get(key)).toBeNull();
  } finally {
    db.close();
  }
});
test("complete pagination, duplicate collapse and interval boundaries", async () => {
  const result = await collect(
    plan,
    201,
    "prior",
    async (_, cursor, start, end) => {
      expect([start, end]).toEqual([100, 200]);
      return {
        cursor,
        next: cursor === "start" ? "two" : null,
        rows: [row, { ...row, arrival: 200, id: "out" }],
      };
    },
  );
  expect(result.count).toBe(1);
  expect(result.data).not.toContain("out");
  await expect(collect(plan, 199, "prior", read)).rejects.toThrow("window");
  await expect(collect(plan, 200, "", read)).rejects.toThrow("prior body");
  for (const page of [
    { cursor: "start", next: "start", rows: [row] },
    { cursor: "start", next: null, rows: [] },
    { cursor: "start", next: null, rows: [row, { ...row, detail: "changed" }] },
    { cursor: "last", next: null, rows: [row] },
  ]) {
    await expect(
      collect(plan, 201, "prior", async () => page),
    ).rejects.toThrow();
  }
});
test("every brief is stable across periods, volatile details stay last", async () => {
  for (const kind of Object.keys(briefs) as DraftKind[]) {
    const a = await collect({ ...plan, kind }, 201, "first", read);
    const b = await collect(
      { ...plan, kind, period: "other" },
      201,
      "next",
      read,
    );
    expect(a.instructions).toBe(b.instructions);
    expect(a.data).not.toBe(b.data);
    expect(a.key).not.toBe(b.key);
  }
});
test("weighted cache rate, retry cost and incomplete telemetry", () => {
  const a = {
    task: "task",
    attempt: "one",
    provider: "p",
    model: "m",
    input: 100,
    cached: 80,
    output: 50,
    cashMicros: 10,
    accepted: false,
  };
  const b = { ...a, attempt: "two", input: 300, cached: 100, accepted: true };
  expect(usage([a, b])).toMatchObject({
    inputHitRate: 0.45,
    cashMicros: 20,
    perAcceptedMicros: 20,
    accepted: 1,
  });
  expect(usage([a, { ...b, cashMicros: null, input: null }])).toMatchObject({
    inputHitRate: 0.8,
    comparable: 1,
    perAcceptedMicros: null,
  });
  expect(usage([]).inputHitRate).toBeNull();
  expect(() => usage([a, a])).toThrow("duplicate");
  expect(() => usage([{ ...a, cached: 101 }])).toThrow("impossible");
});
test("reference memory excludes unrelated scopes, expired and conflicting facts", () => {
  const a: MemoryRef = {
    scope: "sample",
    purpose: "care",
    source: "github",
    record: "example",
    version: "a",
    observed: 150,
    expires: 300,
    fact: "rev a",
  };
  const fetch = (rows: MemoryRef[]) =>
    context(rows, "sample", "care", new Set(["github:example"]), 200);
  expect(
    fetch([
      a,
      { ...a, scope: "other" },
      { ...a, purpose: "status" },
      { ...a, expires: 200 },
      { ...a, observed: 201 },
      { ...a, record: "other" },
    ]),
  ).toEqual([a]);
  expect(() => fetch([a, { ...a, version: "b" }])).toThrow("conflicting");
});

test.each([
  "stop",
  "expiry",
  "late-expiry",
  "quota",
  "changed-grant",
  "changed-model",
  "metered",
  "backwards-clock",
  "revoked",
])("no start when %s wins at a store boundary", async (mode) => {
  const db = open();
  let starts = 0,
    now = 201;
  let current: Route | null = route;
  const store: Store = {
    get: db.store.get,
    async change(sql, args) {
      const n = await db.store.change(sql, args);
      if (n === 1 && sql.startsWith("INSERT")) {
        if (mode === "stop")
          expect(await record(db.store, key, { type: "stop-requested" })).toBe(
            1,
          );
        if (mode === "expiry") now = route.expires;
        if (mode === "quota") current = { ...route, remaining: 0 };
        if (mode === "metered") current = { ...route, admission: "metered" };
        if (mode === "backwards-clock") now = 200;
        if (mode === "revoked") current = null;
        if (mode === "changed-model") current = { ...route, model: "fallback" };
        if (mode === "changed-grant")
          current = { ...route, reservationId: "new" };
      }
      if (
        mode === "late-expiry" &&
        sql.startsWith("UPDATE draft_attempts SET state='dispatching'")
      )
        now = route.expires;
      return n;
    },
  };
  try {
    const pilot: Pilot = {
      store,
      clock: () => now,
      authority: () => current,
      destination,
      source: read,
      route,
      fire: async () => {
        starts++;
        return { status: 202, run: null };
      },
    };
    const outcome = mode === "stop" ? "stopped" : "refused";
    expect(await draft(plan, "prior", pilot)).toBe(outcome);
    expect(await record(store, key, ack)).toBe(0);
    expect((await store.get(key))?.state).toBe(outcome);
    now = 201;
    current = route;
    expect(await draft(plan, "prior", pilot)).toBe(outcome);
    expect(starts).toBe(0);
  } finally {
    db.close();
  }
});
test("a cancellation racing with dispatch CAS wins before admission", async () => {
  const db = open();
  try {
    const store: Store = {
      get: db.store.get,
      async change(sql, args) {
        if (sql.startsWith("UPDATE draft_attempts SET state='dispatching'"))
          await record(db.store, key, { type: "stop-requested" });
        return db.store.change(sql, args);
      },
    };
    const pilot: Pilot = {
      store,
      clock: () => 201,
      authority,
      destination,
      source: read,
      route,
      fire: async () => {
        throw new Error("unexpected start");
      },
    };
    expect(await draft(plan, "prior", pilot)).toBe("stopped");
  } finally {
    db.close();
  }
});
test.each([
  "provider",
  "model",
  "executor",
  "routeId",
  "reservationId",
] as const)("an unbound %s cannot advance any receipt", async (field) => {
  const { store, close } = open();
  try {
    let starts = 0;
    const binding = { ...route, [field]: "different" };
    const pilot: Pilot = {
      store,
      clock: () => 201,
      authority,
      destination,
      source: read,
      route,
      fire: async () => {
        starts++;
        return { status: 202, run: "run-1", binding };
      },
    };
    expect(await draft(plan, "prior", pilot)).toBe("ack-conflict");
    expect(await draft(plan, "prior", pilot)).toBe("reconcile");
    expect(starts).toBe(1);
    expect((await store.get(key))?.run).toBeNull();
    expect(await record(store, key, ack)).toBe(1);
    expect(await record(store, key, { ...done, binding })).toBe(0);
    expect(await record(store, key, done)).toBe(1);
    expect(await record(store, key, { ...proof, binding })).toBe(0);
    expect(await record(store, key, { ...proof, destination: key })).toBe(0);
    expect(await record(store, key, proof)).toBe(1);
  } finally {
    close();
  }
});
test("unique attempt grants and immutable destination", async () => {
  const { store, close } = open();
  try {
    expect(await reserve(store, key, "a", route, 201, destination)).toBe(
      "reserved",
    );
    expect(await reserve(store, "another", "b", route, 201, "other")).toBe(
      "refused",
    );
    await expect(
      reserve(store, key, "a", route, 201, "changed"),
    ).rejects.toThrow("conflicting");
    await expect(reserve(store, key, "a", route, 201, key)).rejects.toThrow(
      "independent destination",
    );
    expect(await record(store, key, ack)).toBe(0);
  } finally {
    close();
  }
});
test("a post-admission stop retains custody even if ack is delayed", async () => {
  const { store, close } = open();
  try {
    let starts = 0;
    const pilot: Pilot = {
      store,
      clock: () => 201,
      authority,
      destination,
      source: read,
      route,
      fire: async () => {
        starts++;
        await record(store, key, { type: "stop-requested" });
        return { status: 202, run: "run-1", binding: route };
      },
    };
    expect(await draft(plan, "prior", pilot)).toBe("reconcile");
    expect(await store.get(key)).toMatchObject({
      run: "run-1",
      state: "stopping",
    });
    expect(await draft(plan, "prior", pilot)).toBe("reconcile");
    expect(starts).toBe(1);
    expect(await record(store, key, done)).toBe(0);
  } finally {
    close();
  }
});
test("a 202 with an ID but no independent binding never fabricates one", async () => {
  const { store, close } = open();
  try {
    const pilot: Pilot = {
      store,
      clock: () => 201,
      authority,
      destination,
      source: read,
      route,
      fire: async () => ({ status: 202, run: "run-1" }),
    };
    expect(await draft(plan, "prior", pilot)).toBe("ack-conflict");
    expect((await store.get(key))?.run).toBeNull();
  } finally {
    close();
  }
});
