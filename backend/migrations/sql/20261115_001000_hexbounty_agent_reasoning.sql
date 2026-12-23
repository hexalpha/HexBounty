-- +goose Up
ALTER TABLE hex_workspace_agents
  ADD COLUMN IF NOT EXISTS max_total_tokens INTEGER NOT NULL DEFAULT 4096,
  ADD COLUMN IF NOT EXISTS allowed_tools JSONB NOT NULL
    DEFAULT '["whoami","uname","nmap","dig","nslookup","curl","nuclei","httpx","whatweb","subfinder"]'::jsonb;
ALTER TABLE hex_workspace_agents
  ADD CONSTRAINT hex_workspace_agents_total_budget_valid CHECK (max_total_tokens BETWEEN 256 AND 8192);

ALTER TABLE hex_workspace_agent_decisions
  ADD COLUMN IF NOT EXISTS remaining_question TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS completion_token_limit INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS model_context JSONB NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS model_response JSONB NOT NULL DEFAULT '{}'::jsonb;

-- +goose Down
ALTER TABLE hex_workspace_agent_decisions
  DROP COLUMN IF EXISTS model_response,
  DROP COLUMN IF EXISTS model_context,
  DROP COLUMN IF EXISTS completion_token_limit,
  DROP COLUMN IF EXISTS remaining_question;
ALTER TABLE hex_workspace_agents
  DROP CONSTRAINT IF EXISTS hex_workspace_agents_total_budget_valid,
  DROP COLUMN IF EXISTS allowed_tools,
  DROP COLUMN IF EXISTS max_total_tokens;
