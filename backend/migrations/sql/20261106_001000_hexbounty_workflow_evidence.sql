-- +goose Up
CREATE TABLE IF NOT EXISTS hex_workspace_workflow_evidence (
  id BIGSERIAL PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  run_id TEXT NOT NULL REFERENCES hex_workspace_runs(id) ON DELETE CASCADE,
  task_id TEXT NOT NULL REFERENCES hex_workspace_workflow_tasks(id) ON DELETE CASCADE,
  tool TEXT NOT NULL,
  target TEXT NOT NULL,
  data JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS hex_workspace_workflow_evidence_task_idx
  ON hex_workspace_workflow_evidence (tenant_id, task_id, created_at);

-- +goose Down
DROP TABLE IF EXISTS hex_workspace_workflow_evidence;
