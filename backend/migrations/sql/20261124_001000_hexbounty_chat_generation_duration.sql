-- +goose Up
ALTER TABLE hex_chat_messages ADD COLUMN IF NOT EXISTS generation_nanos BIGINT NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE hex_chat_messages DROP COLUMN IF EXISTS generation_nanos;
