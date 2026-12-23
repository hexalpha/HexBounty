-- +goose Up
CREATE UNIQUE INDEX IF NOT EXISTS hex_workspace_agent_report_once_idx
  ON hex_workspace_reports (tenant_id, run_id)
  WHERE title = 'Automated agent assessment' AND deleted_at IS NULL;

-- +goose Down
DROP INDEX IF EXISTS hex_workspace_agent_report_once_idx;
