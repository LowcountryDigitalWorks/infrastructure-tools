#!/usr/bin/env node
/**
 * Offline Milestone 2 verification.
 * - wrangler deploy --dry-run (no upload, no Cloudflare credentials)
 * - apply 0001_init.sql + 0002_commercial.sql to a fresh SQLite database
 * - re-apply for idempotency
 * - apply the same migrations through wrangler d1 --local
 *
 * Never deploys. Never calls live Formaloo.
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const migrationsDir = join(root, "migrations");
const migrations = ["0001_init.sql", "0002_commercial.sql", "0003_milestone3.sql"];
const requiredTables = [
  "processed_events",
  "workflow_receipts",
  "approval_requests",
  "reconciliation_runs",
  "formaloo_dispatches",
  "commercial_records",
  "workflow_runs",
  "workflow_steps",
  "dead_letters",
  "audit_events",
];

function fail(message) {
  console.error(`verify-offline: ${message}`);
  process.exit(1);
}

function run(command, args, extraEnv = {}) {
  const result = spawnSync(command, args, {
    cwd: root,
    encoding: "utf8",
    env: {
      ...process.env,
      WRANGLER_SEND_METRICS: "false",
      ...extraEnv,
    },
  });
  if (result.status !== 0) {
    fail(
      `${command} ${args.join(" ")} failed (${result.status}):\n${result.stdout}\n${result.stderr}`,
    );
  }
  return `${result.stdout}\n${result.stderr}`;
}

function tableNames(db) {
  return db
    .prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .all()
    .map((row) => row.name);
}

function applySqliteMigrations(db) {
  for (const file of migrations) {
    db.exec(readFileSync(join(migrationsDir, file), "utf8"));
  }
}

const wranglerToml = readFileSync(join(root, "wrangler.toml"), "utf8");
if (!wranglerToml.includes('name = "ldw-durable-workflows"')) {
  fail("wrangler.toml is missing the expected Worker name");
}
if (!wranglerToml.includes('database_id = "00000000-0000-0000-0000-000000000000"')) {
  fail("wrangler.toml must keep the all-zero D1 placeholder in this draft");
}

const dryRunOut = mkdtempSync(join(tmpdir(), "ldw-dw-dry-run-"));
try {
  const dryRunLog = run("npx", [
    "wrangler",
    "deploy",
    "--dry-run",
    "--outdir",
    dryRunOut,
  ]);
  if (!dryRunLog.includes("--dry-run: exiting now.")) {
    fail("wrangler deploy --dry-run did not confirm a dry run");
  }
  if (!dryRunLog.includes("env.DB (ldw-durable-workflows)")) {
    fail("wrangler dry-run did not bind the D1 database");
  }
  if (!dryRunLog.includes("env.INTAKE_WORKFLOW (IntakeWorkflow)")) {
    fail("wrangler dry-run did not bind IntakeWorkflow");
  }
  if (!dryRunLog.includes("env.PROPOSAL_WORKFLOW (ProposalWorkflow)")) {
    fail("wrangler dry-run did not bind ProposalWorkflow");
  }
  if (!dryRunLog.includes("env.ONBOARDING_WORKFLOW (OnboardingWorkflow)")) {
    fail("wrangler dry-run did not bind OnboardingWorkflow");
  }
  if (!dryRunLog.includes("env.CARE_WORKFLOW (CareWorkflow)")) {
    fail("wrangler dry-run did not bind CareWorkflow");
  }
} finally {
  rmSync(dryRunOut, { recursive: true, force: true });
}

const sqliteDir = mkdtempSync(join(tmpdir(), "ldw-dw-sqlite-"));
try {
  const db = new DatabaseSync(join(sqliteDir, "fresh.sqlite"));
  applySqliteMigrations(db);
  const first = tableNames(db);
  for (const table of requiredTables) {
    if (!first.includes(table)) {
      fail(`fresh SQLite schema missing table ${table}`);
    }
  }
  applySqliteMigrations(db);
  const second = tableNames(db);
  if (JSON.stringify(second) !== JSON.stringify(first)) {
    fail("re-applying migrations changed the SQLite schema");
  }
  db.close();
} finally {
  rmSync(sqliteDir, { recursive: true, force: true });
}

const persistDir = mkdtempSync(join(tmpdir(), "ldw-dw-d1-"));
try {
  run("npx", [
    "wrangler",
    "d1",
    "migrations",
    "apply",
    "ldw-durable-workflows",
    "--local",
    "--persist-to",
    persistDir,
  ]);
  const reapply = run("npx", [
    "wrangler",
    "d1",
    "migrations",
    "apply",
    "ldw-durable-workflows",
    "--local",
    "--persist-to",
    persistDir,
  ]);
  if (!reapply.includes("No migrations to apply")) {
    fail("local D1 migration re-apply was not a no-op");
  }
  const listed = run("npx", [
    "wrangler",
    "d1",
    "execute",
    "ldw-durable-workflows",
    "--local",
    "--persist-to",
    persistDir,
    "--command",
    "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name;",
  ]);
  for (const table of requiredTables) {
    if (!listed.includes(table)) {
      fail(`local D1 schema missing table ${table}`);
    }
  }
} finally {
  rmSync(persistDir, { recursive: true, force: true });
}

console.log("verify-offline: wrangler dry-run and D1/SQLite migrations passed");
