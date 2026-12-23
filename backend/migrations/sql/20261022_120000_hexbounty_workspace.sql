-- +goose Up
-- Phase 2 foundation for the tenant-scoped HexBounty workspace.  These tables
-- are deliberately separate from the HexBounty flow tables so the parent
-- deployment can continue to migrate and operate independently.
CREATE TABLE IF NOT EXISTS hex_workspace_runs (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  user_id BIGINT NOT NULL,
  program TEXT NOT NULL,
  target TEXT NOT NULL,
  allowed_assets JSONB NOT NULL DEFAULT '[]'::jsonb,
  excluded_assets JSONB NOT NULL DEFAULT '[]'::jsonb,
  notes TEXT NOT NULL DEFAULT '',
  mode TEXT NOT NULL DEFAULT 'read-only',
  status TEXT NOT NULL DEFAULT 'queued',
  current_phase TEXT NOT NULL DEFAULT 'intake',
  idempotency_key TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT hex_workspace_runs_mode_read_only CHECK (mode = 'read-only'),
  CONSTRAINT hex_workspace_runs_status_known CHECK (status IN ('queued', 'running', 'awaiting-approval', 'complete', 'failed', 'cancelled'))
);

CREATE UNIQUE INDEX IF NOT EXISTS hex_workspace_runs_user_idempotency_idx
  ON hex_workspace_runs (tenant_id, user_id, idempotency_key)
  WHERE idempotency_key <> '';
CREATE INDEX IF NOT EXISTS hex_workspace_runs_user_created_idx
  ON hex_workspace_runs (tenant_id, user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS hex_workspace_events (
  sequence BIGSERIAL PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  run_id TEXT NOT NULL REFERENCES hex_workspace_runs(id) ON DELETE CASCADE,
  user_id BIGINT NOT NULL,
  event_type TEXT NOT NULL,
  phase TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'INFO',
  message TEXT NOT NULL DEFAULT '',
  stdout TEXT NOT NULL DEFAULT '',
  stderr TEXT NOT NULL DEFAULT '',
  payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS hex_workspace_events_run_sequence_idx
  ON hex_workspace_events (tenant_id, run_id, sequence);

CREATE TABLE IF NOT EXISTS hex_workspace_approvals (
  id BIGSERIAL PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  run_id TEXT NOT NULL REFERENCES hex_workspace_runs(id) ON DELETE CASCADE,
  user_id BIGINT NOT NULL,
  action TEXT NOT NULL,
  command_preview TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'approved',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS hex_workspace_approvals_run_idx
  ON hex_workspace_approvals (tenant_id, run_id, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS hex_workspace_approvals;
DROP TABLE IF EXISTS hex_workspace_events;
DROP TABLE IF EXISTS hex_workspace_runs;
