-- +goose Up
ALTER TABLE hex_workspace_runs
  ADD COLUMN IF NOT EXISTS autonomy_mode TEXT NOT NULL DEFAULT 'MANUAL';

-- +goose Down
ALTER TABLE hex_workspace_runs
  DROP COLUMN IF EXISTS autonomy_mode;
