-- +goose Up
ALTER TABLE hex_chat_messages ADD COLUMN IF NOT EXISTS prompt_tokens INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hex_chat_messages ADD COLUMN IF NOT EXISTS output_tokens INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE hex_chat_messages DROP COLUMN IF EXISTS output_tokens;
ALTER TABLE hex_chat_messages DROP COLUMN IF EXISTS prompt_tokens;
