-- +goose Up
CREATE TABLE hex_workspace_web_artifacts (
 tenant_id TEXT NOT NULL,
 run_id TEXT NOT NULL,
 owner_user_id BIGINT NOT NULL,
 operation_id TEXT NOT NULL,
 artifact_id TEXT NOT NULL,
 content_type TEXT NOT NULL CHECK(content_type='image/png'),
 sha256 TEXT NOT NULL,
 content_base64 TEXT NOT NULL CHECK(length(content_base64)<=350000),
 created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(tenant_id,run_id,owner_user_id,artifact_id)
);
CREATE INDEX hex_workspace_web_artifacts_run_idx ON hex_workspace_web_artifacts(tenant_id,owner_user_id,run_id);
-- +goose Down
DROP TABLE hex_workspace_web_artifacts;
