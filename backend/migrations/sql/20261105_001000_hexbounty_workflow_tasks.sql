-- +goose Up
CREATE TABLE IF NOT EXISTS hex_workspace_workflow_tasks (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  run_id TEXT NOT NULL REFERENCES hex_workspace_runs(id) ON DELETE CASCADE,
  user_id BIGINT NOT NULL,
  tool TEXT NOT NULL,
  target TEXT NOT NULL,
  ports JSONB NOT NULL DEFAULT '[]'::jsonb,
  path TEXT NOT NULL DEFAULT '',
  depends_on TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'queued',
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 1,
  cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
  stdout TEXT NOT NULL DEFAULT '',
  stderr TEXT NOT NULL DEFAULT '',
  exit_code INTEGER NOT NULL DEFAULT -1,
  duration_ms BIGINT NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  CONSTRAINT hex_workspace_workflow_tasks_status_known CHECK (status IN ('queued', 'running', 'complete', 'failed', 'cancelled'))
);
CREATE INDEX IF NOT EXISTS hex_workspace_workflow_tasks_run_idx
  ON hex_workspace_workflow_tasks (tenant_id, run_id, created_at);
CREATE INDEX IF NOT EXISTS hex_workspace_workflow_tasks_queue_idx
  ON hex_workspace_workflow_tasks (tenant_id, status, created_at);

-- +goose Down
DROP TABLE IF EXISTS hex_workspace_workflow_tasks;
