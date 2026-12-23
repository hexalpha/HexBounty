-- +goose Up
-- Keep deletion audit records independent from run rows because run-owned
-- events and approvals are removed by the run's ON DELETE CASCADE behavior.
CREATE TABLE IF NOT EXISTS hex_workspace_audit_events (
  id BIGSERIAL PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  user_id BIGINT NOT NULL,
  event_type TEXT NOT NULL,
  phase TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'INFO',
  message TEXT NOT NULL DEFAULT '',
  payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS hex_workspace_audit_events_scope_idx
  ON hex_workspace_audit_events (tenant_id, run_id, created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS hex_workspace_audit_events;
