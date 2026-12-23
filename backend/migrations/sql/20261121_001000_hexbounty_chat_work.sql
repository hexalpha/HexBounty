-- +goose Up
CREATE TABLE hex_chat_conversations (
 id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, user_id BIGINT NOT NULL,
 title TEXT NOT NULL, model TEXT NOT NULL DEFAULT '', context_tokens INTEGER NOT NULL DEFAULT 4096,
 max_tokens INTEGER NOT NULL DEFAULT 512, deleted BOOLEAN NOT NULL DEFAULT FALSE,
 created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX hex_chat_owner ON hex_chat_conversations(tenant_id,user_id,updated_at DESC);
CREATE TABLE hex_chat_messages (
 id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL REFERENCES hex_chat_conversations(id),
 sequence BIGSERIAL UNIQUE, role TEXT NOT NULL CHECK(role IN ('user','assistant')),
 content TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, error TEXT NOT NULL DEFAULT '',
 active BOOLEAN NOT NULL DEFAULT TRUE, sources JSONB NOT NULL DEFAULT '[]',
 created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX hex_chat_message_order ON hex_chat_messages(conversation_id,sequence);
CREATE TABLE hex_chat_files (
 id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL REFERENCES hex_chat_conversations(id),
 name TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL,
 removed BOOLEAN NOT NULL DEFAULT FALSE, pages JSONB NOT NULL DEFAULT '[]', warning TEXT NOT NULL DEFAULT '', image_data BYTEA,
 created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX hex_chat_files_conversation ON hex_chat_files(conversation_id);
CREATE TABLE hex_chat_events (
 sequence BIGSERIAL PRIMARY KEY, conversation_id TEXT NOT NULL REFERENCES hex_chat_conversations(id),
 message_id TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX hex_chat_event_order ON hex_chat_events(conversation_id,sequence);
CREATE TABLE hex_work_settings (
 tenant_id TEXT NOT NULL, user_id BIGINT NOT NULL, run_id TEXT NOT NULL,
 target_type TEXT NOT NULL, intensity TEXT NOT NULL, objective TEXT NOT NULL, isolated_lab BOOLEAN NOT NULL DEFAULT FALSE,
 PRIMARY KEY(tenant_id,run_id)
);
CREATE TABLE hex_work_research (
 id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, user_id BIGINT NOT NULL, run_id TEXT NOT NULL,
 query TEXT NOT NULL, data JSONB NOT NULL, sha256 TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
-- +goose Down
DROP TABLE hex_work_research;
DROP TABLE hex_work_settings;
DROP TABLE hex_chat_events;
DROP TABLE hex_chat_files;
DROP TABLE hex_chat_messages;
DROP TABLE hex_chat_conversations;
