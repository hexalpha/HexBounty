-- +goose Up
CREATE TABLE hex_workspace_lab_executions (
  tenant_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  owner_user_id BIGINT NOT NULL,
  operation_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('proposed','approved','running','complete','failed','blocked','cancelled','needs_review')),
  invocation TEXT NOT NULL,
  result TEXT NOT NULL DEFAULT '{}',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (tenant_id, run_id, owner_user_id, operation_id)
);
CREATE INDEX hex_workspace_lab_queue_idx ON hex_workspace_lab_executions (tenant_id, run_id, status);

-- +goose Down
DROP TABLE hex_workspace_lab_executions;
