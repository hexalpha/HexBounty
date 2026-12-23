-- +goose Up
-- Preserve unknown completion separately from successful or cancelled execution.
ALTER TABLE hex_workspace_lab_executions DROP CONSTRAINT hex_workspace_lab_executions_status_check;
ALTER TABLE hex_workspace_lab_executions ADD CONSTRAINT hex_workspace_lab_executions_status_check
 CHECK (status IN ('proposed','approved','running','complete','failed','blocked','cancelled','needs_review','interrupted'));

-- +goose Down
-- Unknown outcomes remain unknown when reverting to the older vocabulary.
UPDATE hex_workspace_lab_executions SET status='needs_review' WHERE status='interrupted';
ALTER TABLE hex_workspace_lab_executions DROP CONSTRAINT hex_workspace_lab_executions_status_check;
ALTER TABLE hex_workspace_lab_executions ADD CONSTRAINT hex_workspace_lab_executions_status_check
 CHECK (status IN ('proposed','approved','running','complete','failed','blocked','cancelled','needs_review'));
