-- +goose Up
ALTER TABLE hex_workspace_approvals
  ADD COLUMN IF NOT EXISTS command_fingerprint TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS hex_workspace_approvals_fingerprint_idx
  ON hex_workspace_approvals (tenant_id, run_id, user_id, command_fingerprint, status);

-- +goose Down
DROP INDEX IF EXISTS hex_workspace_approvals_fingerprint_idx;
ALTER TABLE hex_workspace_approvals
  DROP COLUMN IF EXISTS command_fingerprint;
