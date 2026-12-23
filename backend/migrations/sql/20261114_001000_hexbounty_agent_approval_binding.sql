-- +goose Up
ALTER TABLE hex_workspace_approvals
  ADD COLUMN IF NOT EXISTS agent_decision_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS hex_workspace_approvals_agent_decision_idx
  ON hex_workspace_approvals (tenant_id, agent_decision_id)
  WHERE agent_decision_id IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS hex_workspace_approvals_agent_decision_idx;
ALTER TABLE hex_workspace_approvals
  DROP COLUMN IF EXISTS agent_decision_id;
