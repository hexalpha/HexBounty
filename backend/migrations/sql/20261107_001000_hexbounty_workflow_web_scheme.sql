-- +goose Up
ALTER TABLE hex_workspace_workflow_tasks
  ADD COLUMN IF NOT EXISTS scheme TEXT NOT NULL DEFAULT 'https';

-- +goose StatementBegin
DO $migration$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'hex_workspace_workflow_tasks_scheme_known'
      AND conrelid = 'hex_workspace_workflow_tasks'::regclass
  ) THEN
    ALTER TABLE hex_workspace_workflow_tasks
      ADD CONSTRAINT hex_workspace_workflow_tasks_scheme_known
      CHECK (scheme IN ('http', 'https'));
  END IF;
END
$migration$;
-- +goose StatementEnd

-- +goose Down
ALTER TABLE hex_workspace_workflow_tasks
  DROP CONSTRAINT IF EXISTS hex_workspace_workflow_tasks_scheme_known;
ALTER TABLE hex_workspace_workflow_tasks
  DROP COLUMN IF EXISTS scheme;
