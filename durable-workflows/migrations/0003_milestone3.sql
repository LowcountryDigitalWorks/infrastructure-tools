-- Milestone 3 operator state: proposal, onboarding, website-care runs,
-- step history, dead letters, and audit export. Idempotency lives here,
-- not in Cloudflare Workflow instance IDs.

CREATE TABLE IF NOT EXISTS workflow_runs (
  run_id TEXT PRIMARY KEY NOT NULL,
  workflow_kind TEXT NOT NULL,
  status TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  opportunity_ref TEXT,
  engagement_ref TEXT,
  payload_json TEXT NOT NULL,
  result_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  completed_at TEXT,
  UNIQUE (idempotency_key)
);

CREATE TABLE IF NOT EXISTS workflow_steps (
  step_id TEXT PRIMARY KEY NOT NULL,
  run_id TEXT NOT NULL,
  step_name TEXT NOT NULL,
  status TEXT NOT NULL,
  detail_json TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (run_id, step_name)
);

CREATE TABLE IF NOT EXISTS dead_letters (
  dead_letter_id TEXT PRIMARY KEY NOT NULL,
  run_id TEXT NOT NULL,
  workflow_kind TEXT NOT NULL,
  reason TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  replayed_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_events (
  audit_id TEXT PRIMARY KEY NOT NULL,
  run_id TEXT,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  detail_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_workflow_runs_status ON workflow_runs (status);
CREATE INDEX IF NOT EXISTS idx_workflow_runs_kind ON workflow_runs (workflow_kind);
CREATE INDEX IF NOT EXISTS idx_workflow_steps_run_id ON workflow_steps (run_id);
CREATE INDEX IF NOT EXISTS idx_dead_letters_status ON dead_letters (status);
CREATE INDEX IF NOT EXISTS idx_audit_events_run_id ON audit_events (run_id);
