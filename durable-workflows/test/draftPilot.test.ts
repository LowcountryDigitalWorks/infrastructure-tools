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
  model: "fixture",
  admission: "included",
  remaining: 1,
  expires: 400,
  paidFallback: false,
};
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
const ack = { type: "accepted" as const, run: "run-1" };
const done = { type: "done" as const, run: "run-1", version: "v1" };
const proof = {
  type: "readback" as const,
  run: "run-1",
  version: "v1",
  destination: key,
};
test("one draft under a race, status and matching readback required after a restart", async () => {
  const dir = mkdtempSync(join(tmpdir(), "draft-pilot-"));
  let db = open(join(dir, "journal.db"));
  try {
    let starts = 0;
    const pilot: Pilot = {
      store: db.store,
      clock: () => 201,
      source: read,
      route,
      fire: async () => {
        starts++;
        return { status: 202, run: "run-1" };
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
      expect((await db.store.get(key))?.state).toBe("reserved");
    } finally {
      db.close();
    }
  },
);
test("a stop requires independent release, including a late run ID", async () => {
  const { store, close } = open();
  try {
    await reserve(store, key, "abc", route, 201);
    await record(store, key, { type: "stop-requested" });
    await record(store, key, ack);
    expect(await record(store, key, done)).toBe(0);
    expect(
      await record(store, key, {
        type: "stopped",
        run: "run-1",
        released: false,
      }),
    ).toBe(0);
    expect((await store.get(key))?.state).toBe("stopping");
    expect(
      await record(store, key, {
        type: "stopped",
        run: "run-1",
        released: true,
      }),
    ).toBe(1);
    expect(await reserve(store, key, "abc", route, 201)).toBe("reconcile");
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
