-- +goose Up
ALTER TABLE hex_workspace_workflow_tasks
  ADD COLUMN IF NOT EXISTS execution_id TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS idempotency_key TEXT NOT NULL DEFAULT '';

UPDATE hex_workspace_workflow_tasks
SET execution_id = id,
    idempotency_key = 'hex-workflow:' || tenant_id || ':' || id
WHERE execution_id = '' OR idempotency_key = '';

CREATE UNIQUE INDEX IF NOT EXISTS hex_workspace_workflow_execution_id_idx
  ON hex_workspace_workflow_tasks (execution_id)
  WHERE execution_id <> '';
CREATE UNIQUE INDEX IF NOT EXISTS hex_workspace_workflow_idempotency_idx
  ON hex_workspace_workflow_tasks (tenant_id, idempotency_key)
  WHERE idempotency_key <> '';

ALTER TABLE hex_workspace_workflow_tasks
  DROP CONSTRAINT IF EXISTS hex_workspace_workflow_tasks_status_known;
ALTER TABLE hex_workspace_workflow_tasks
  ADD CONSTRAINT hex_workspace_workflow_tasks_status_known
  CHECK (status IN ('queued', 'running', 'complete', 'failed', 'cancelled', 'needs_review'));

-- +goose Down
UPDATE hex_workspace_workflow_tasks
SET status = 'failed',
    error = 'previously marked needs_review before execution-recovery downgrade'
WHERE status = 'needs_review';

ALTER TABLE hex_workspace_workflow_tasks
  DROP CONSTRAINT IF EXISTS hex_workspace_workflow_tasks_status_known;
ALTER TABLE hex_workspace_workflow_tasks
  ADD CONSTRAINT hex_workspace_workflow_tasks_status_known
  CHECK (status IN ('queued', 'running', 'complete', 'failed', 'cancelled'));
DROP INDEX IF EXISTS hex_workspace_workflow_idempotency_idx;
DROP INDEX IF EXISTS hex_workspace_workflow_execution_id_idx;
ALTER TABLE hex_workspace_workflow_tasks
  DROP COLUMN IF EXISTS idempotency_key,
  DROP COLUMN IF EXISTS execution_id;
