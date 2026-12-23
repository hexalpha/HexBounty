-- +goose Up
CREATE TABLE IF NOT EXISTS hex_workspace_assessment_jobs (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  owner_user_id BIGINT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  report_id TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT hex_workspace_assessment_jobs_status_known CHECK (status IN ('queued', 'running', 'complete', 'failed', 'cancelled')),
  CONSTRAINT hex_workspace_assessment_jobs_run_unique UNIQUE (tenant_id, run_id)
);

CREATE TABLE IF NOT EXISTS hex_workspace_findings (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  target TEXT NOT NULL,
  tool TEXT NOT NULL,
  detection_type TEXT NOT NULL,
  severity TEXT NOT NULL,
  evidence_id BIGINT NOT NULL REFERENCES hex_workspace_workflow_evidence(id) ON DELETE CASCADE,
  reproduction_notes TEXT NOT NULL DEFAULT '',
  verification_status TEXT NOT NULL,
  remediation TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS hex_workspace_findings_run_idx
  ON hex_workspace_findings (tenant_id, run_id, created_at);

-- +goose Down
DROP TABLE IF EXISTS hex_workspace_findings;
DROP TABLE IF EXISTS hex_workspace_assessment_jobs;
