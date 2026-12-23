-- +goose Up
-- Reports are independent HexWorkspace records. They deliberately do not use
-- provider, toolcall, screenshot, user_resource, or flow storage.
CREATE UNIQUE INDEX IF NOT EXISTS hex_workspace_runs_tenant_id_id_idx
  ON hex_workspace_runs (tenant_id, id);

CREATE TABLE IF NOT EXISTS hex_workspace_reports (
  id                  TEXT PRIMARY KEY,
  tenant_id           TEXT NOT NULL,
  owner_user_id       BIGINT NOT NULL,
  created_by_user_id  BIGINT NOT NULL,
  run_id              TEXT NOT NULL,
  title               TEXT NOT NULL,
  severity            TEXT NOT NULL,
  asset               TEXT NOT NULL DEFAULT '',
  impact              TEXT NOT NULL,
  reproduction_summary TEXT NOT NULL,
  evidence            JSONB NOT NULL DEFAULT '[]'::jsonb,
  remediation         TEXT NOT NULL DEFAULT '',
  reference_urls      JSONB NOT NULL DEFAULT '[]'::jsonb,
  status              TEXT NOT NULL DEFAULT 'draft',
  revision            INTEGER NOT NULL DEFAULT 1,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at          TIMESTAMPTZ NULL,
  CONSTRAINT hex_workspace_reports_status_check CHECK (status = 'draft'),
  CONSTRAINT hex_workspace_reports_run_tenant_fk
    FOREIGN KEY (tenant_id, run_id)
    REFERENCES hex_workspace_runs (tenant_id, id)
    ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS hex_workspace_reports_owner_idx
  ON hex_workspace_reports (tenant_id, owner_user_id, created_at DESC, id DESC)
  WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS hex_workspace_reports_run_idx
  ON hex_workspace_reports (tenant_id, run_id, created_at DESC)
  WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS hex_workspace_reports_status_idx
  ON hex_workspace_reports (tenant_id, status, updated_at DESC)
  WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS hex_workspace_report_idempotency (
  id                    BIGSERIAL PRIMARY KEY,
  tenant_id             TEXT NOT NULL,
  owner_user_id         BIGINT NOT NULL,
  idempotency_key_hash  TEXT NOT NULL,
  request_hash          TEXT NOT NULL,
  report_id             TEXT NOT NULL REFERENCES hex_workspace_reports(id) ON DELETE CASCADE,
  response_status       INTEGER NOT NULL,
  response_json         JSONB NOT NULL,
  created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT hex_workspace_report_idempotency_key_unique
    UNIQUE (tenant_id, owner_user_id, idempotency_key_hash)
);
CREATE INDEX IF NOT EXISTS hex_workspace_report_idempotency_report_idx
  ON hex_workspace_report_idempotency (tenant_id, report_id);

CREATE TABLE IF NOT EXISTS hex_workspace_report_audit_events (
  id              BIGSERIAL PRIMARY KEY,
  tenant_id       TEXT NOT NULL,
  report_id       TEXT NOT NULL,
  run_id          TEXT NOT NULL,
  actor_user_id   BIGINT NOT NULL,
  action          TEXT NOT NULL,
  outcome         TEXT NOT NULL,
  payload         JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS hex_workspace_report_audit_scope_idx
  ON hex_workspace_report_audit_events (tenant_id, report_id, created_at DESC);
CREATE INDEX IF NOT EXISTS hex_workspace_report_audit_actor_idx
  ON hex_workspace_report_audit_events (tenant_id, actor_user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS hex_workspace_report_events (
  sequence        BIGSERIAL PRIMARY KEY,
  tenant_id       TEXT NOT NULL,
  resource_type   TEXT NOT NULL DEFAULT 'report',
  report_id       TEXT NOT NULL,
  run_id          TEXT NOT NULL,
  owner_user_id   BIGINT NOT NULL,
  actor_user_id   BIGINT NOT NULL,
  event_type      TEXT NOT NULL,
  severity        TEXT NOT NULL DEFAULT 'INFO',
  message         TEXT NOT NULL DEFAULT '',
  payload         JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS hex_workspace_report_events_tenant_idx
  ON hex_workspace_report_events (tenant_id, sequence);
CREATE INDEX IF NOT EXISTS hex_workspace_report_events_report_idx
  ON hex_workspace_report_events (tenant_id, report_id, sequence);
CREATE INDEX IF NOT EXISTS hex_workspace_report_events_owner_idx
  ON hex_workspace_report_events (tenant_id, owner_user_id, sequence);

INSERT INTO privileges (role_id, name) VALUES
  (1, 'hex.reports.admin'), (1, 'hex.reports.view'), (1, 'hex.reports.create'),
  (1, 'hex.reports.edit'), (1, 'hex.reports.delete'),
  (2, 'hex.reports.view'), (2, 'hex.reports.create'), (2, 'hex.reports.edit'),
  (2, 'hex.reports.delete')
ON CONFLICT DO NOTHING;

-- +goose Down
DELETE FROM privileges WHERE name LIKE 'hex.reports.%';
DROP TABLE IF EXISTS hex_workspace_report_events;
DROP TABLE IF EXISTS hex_workspace_report_audit_events;
DROP TABLE IF EXISTS hex_workspace_report_idempotency;
DROP TABLE IF EXISTS hex_workspace_reports;
DROP INDEX IF EXISTS hex_workspace_runs_tenant_id_id_idx;
