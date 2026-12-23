-- +goose Up
CREATE TABLE hex_workspace_lab_findings (
 tenant_id TEXT NOT NULL,
 run_id TEXT NOT NULL,
 owner_user_id BIGINT NOT NULL,
 finding_id TEXT NOT NULL,
 disposition TEXT NOT NULL CHECK (disposition IN ('needs_review','confirmed_observation','false_positive')),
 severity TEXT NOT NULL,
 confidence TEXT NOT NULL,
 body TEXT NOT NULL,
 updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY (tenant_id,run_id,owner_user_id,finding_id)
);
CREATE INDEX hex_workspace_lab_findings_review_idx ON hex_workspace_lab_findings (tenant_id,owner_user_id,disposition);
-- +goose Down
DROP TABLE hex_workspace_lab_findings;
