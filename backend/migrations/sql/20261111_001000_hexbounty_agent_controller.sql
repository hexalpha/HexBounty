-- +goose Up
CREATE TABLE IF NOT EXISTS hex_workspace_agents (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  run_id TEXT NOT NULL REFERENCES hex_workspace_runs(id) ON DELETE CASCADE,
  user_id BIGINT NOT NULL,
  state TEXT NOT NULL DEFAULT 'CREATED',
  objective TEXT NOT NULL,
  target TEXT NOT NULL,
  ports JSONB NOT NULL DEFAULT '[]'::jsonb,
  scheme TEXT NOT NULL DEFAULT 'http',
  path TEXT NOT NULL DEFAULT '/',
  max_decisions INTEGER NOT NULL DEFAULT 5,
  max_executions INTEGER NOT NULL DEFAULT 3,
  max_retries INTEGER NOT NULL DEFAULT 1,
  inference_timeout_seconds INTEGER NOT NULL DEFAULT 45,
  token_budget INTEGER NOT NULL DEFAULT 96,
  decision_count INTEGER NOT NULL DEFAULT 0,
  execution_count INTEGER NOT NULL DEFAULT 0,
  prompt_tokens BIGINT NOT NULL DEFAULT 0,
  completion_tokens BIGINT NOT NULL DEFAULT 0,
  total_tokens BIGINT NOT NULL DEFAULT 0,
  current_task_id TEXT NOT NULL DEFAULT '',
  pending_decision_id TEXT NOT NULL DEFAULT '',
  cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
  error TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT hex_workspace_agents_state_known CHECK
    (state IN ('CREATED','PLANNING','PROPOSAL_VALIDATION','AWAITING_APPROVAL','EXECUTING',
      'COLLECTING_EVIDENCE','EVALUATING_RESULTS','COMPLETED','FAILED','CANCELLED')),
  CONSTRAINT hex_workspace_agents_budget_valid CHECK
    (max_decisions BETWEEN 1 AND 5 AND max_executions BETWEEN 1 AND 3 AND max_retries BETWEEN 0 AND 1
      AND inference_timeout_seconds BETWEEN 1 AND 120 AND token_budget BETWEEN 16 AND 256)
);
CREATE UNIQUE INDEX IF NOT EXISTS hex_workspace_agents_active_run_idx
  ON hex_workspace_agents (tenant_id, run_id)
  WHERE state NOT IN ('COMPLETED','FAILED','CANCELLED');
CREATE INDEX IF NOT EXISTS hex_workspace_agents_run_idx
  ON hex_workspace_agents (tenant_id, run_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS hex_workspace_agent_decisions (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  agent_id TEXT NOT NULL REFERENCES hex_workspace_agents(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL REFERENCES hex_workspace_runs(id) ON DELETE CASCADE,
  sequence INTEGER NOT NULL,
  state TEXT NOT NULL,
  objective TEXT NOT NULL,
  tool TEXT NOT NULL,
  target TEXT NOT NULL,
  ports JSONB NOT NULL DEFAULT '[]'::jsonb,
  path TEXT NOT NULL DEFAULT '',
  scheme TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL,
  command_preview TEXT NOT NULL DEFAULT '',
  command_fingerprint TEXT NOT NULL DEFAULT '',
  requires_approval BOOLEAN NOT NULL DEFAULT TRUE,
  prompt_tokens INTEGER NOT NULL DEFAULT 0,
  completion_tokens INTEGER NOT NULL DEFAULT 0,
  total_tokens INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (agent_id, sequence)
);
CREATE INDEX IF NOT EXISTS hex_workspace_agent_decisions_run_idx
  ON hex_workspace_agent_decisions (tenant_id, run_id, sequence);

-- +goose Down
DROP TABLE IF EXISTS hex_workspace_agent_decisions;
DROP TABLE IF EXISTS hex_workspace_agents;
