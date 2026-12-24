-- Permanent LDW durable-workflow audit schema.
-- Cloudflare Workflows Free retains finished instance state for 3 days;
-- processed_events is the permanent idempotency ledger that outlives that window.
-- Formaloo event_id is metadata only: vendor docs reuse the same ID across submit and update.

CREATE TABLE IF NOT EXISTS processed_events (
  dedupe_key TEXT PRIMARY KEY NOT NULL,
  event_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL,
  source TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  form_id TEXT NOT NULL,
  row_slug TEXT,
  event_type TEXT,
  source_updated_at TEXT,
  revision INTEGER NOT NULL,
  payload_json TEXT NOT NULL,
  received_at TEXT NOT NULL,
  workflow_id TEXT NOT NULL,
  status TEXT NOT NULL,
  UNIQUE (idempotency_key),
  UNIQUE (payload_sha256)
);

CREATE TABLE IF NOT EXISTS workflow_receipts (
  receipt_id TEXT PRIMARY KEY NOT NULL,
  workflow_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  status TEXT NOT NULL,
  formaloo_record_id TEXT,
  readback_verified INTEGER NOT NULL DEFAULT 0,
  ambiguous_hold_reason TEXT,
  completed_at TEXT,
  normalized_payload_json TEXT,
  expected_fields_json TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (workflow_id)
);

CREATE TABLE IF NOT EXISTS approval_requests (
  approval_id TEXT PRIMARY KEY NOT NULL,
  workflow_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  approve_token_hash TEXT NOT NULL,
  reject_token_hash TEXT NOT NULL,
  status TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  decision TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reconciliation_runs (
  run_id TEXT PRIMARY KEY NOT NULL,
  started_at TEXT NOT NULL,
  completed_at TEXT,
  status TEXT NOT NULL,
  report_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS formaloo_dispatches (
  operation_key TEXT PRIMARY KEY NOT NULL,
  workspace_id TEXT NOT NULL,
  form_id TEXT NOT NULL,
  operation_kind TEXT NOT NULL,
  logical_identity TEXT NOT NULL,
  status TEXT NOT NULL,
  formaloo_record_id TEXT,
  hold_reason TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_processed_events_event_id ON processed_events (event_id);
CREATE INDEX IF NOT EXISTS idx_receipts_status ON workflow_receipts (status);
CREATE INDEX IF NOT EXISTS idx_receipts_event_id ON workflow_receipts (event_id);
CREATE INDEX IF NOT EXISTS idx_approvals_workflow_id ON approval_requests (workflow_id);
CREATE INDEX IF NOT EXISTS idx_dispatches_status ON formaloo_dispatches (status);
