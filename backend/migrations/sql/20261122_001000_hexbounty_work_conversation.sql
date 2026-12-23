-- +goose Up
CREATE TABLE hex_work_sessions (
 tenant_id TEXT NOT NULL, run_id TEXT NOT NULL, user_id BIGINT NOT NULL,
 scope_id TEXT NOT NULL, status TEXT NOT NULL, instruction TEXT NOT NULL,
 start_nonce TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(tenant_id,run_id)
);
CREATE TABLE hex_work_messages (
 id TEXT PRIMARY KEY, sequence BIGSERIAL UNIQUE, tenant_id TEXT NOT NULL, run_id TEXT NOT NULL, user_id BIGINT NOT NULL,
 nonce TEXT NOT NULL, role TEXT NOT NULL, content TEXT NOT NULL, status TEXT NOT NULL,
 action TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(tenant_id,run_id,user_id,nonce,role)
);
CREATE INDEX hex_work_message_order ON hex_work_messages(tenant_id,user_id,run_id,created_at,id);
-- +goose Down
DROP TABLE hex_work_messages;
DROP TABLE hex_work_sessions;
