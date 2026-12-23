-- +goose Up
ALTER TABLE hex_workspace_runs
  ADD COLUMN IF NOT EXISTS authorization_confirmed BOOLEAN NOT NULL DEFAULT FALSE;

-- +goose Down
ALTER TABLE hex_workspace_runs
  DROP COLUMN IF EXISTS authorization_confirmed;
