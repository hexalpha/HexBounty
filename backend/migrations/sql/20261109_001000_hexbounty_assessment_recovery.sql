-- +goose Up
ALTER TABLE hex_workspace_assessment_jobs
  ADD COLUMN IF NOT EXISTS task_ids JSONB NOT NULL DEFAULT '[]'::jsonb;

-- +goose Down
ALTER TABLE hex_workspace_assessment_jobs
  DROP COLUMN IF EXISTS task_ids;
