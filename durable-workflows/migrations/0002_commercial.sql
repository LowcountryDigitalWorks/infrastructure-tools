CREATE TABLE IF NOT EXISTS commercial_records (
  scope_key TEXT PRIMARY KEY NOT NULL,
  workspace_id TEXT NOT NULL,
  form_id TEXT NOT NULL,
  stage TEXT NOT NULL,
  revision INTEGER NOT NULL,
  draft_ref TEXT,
  source_revision TEXT,
  contract_ref TEXT,
  service_ref TEXT,
  primary_portal TEXT,
  commercial_ready INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  UNIQUE (service_ref)
);

CREATE INDEX IF NOT EXISTS idx_commercial_stage ON commercial_records (stage);
