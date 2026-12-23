-- +goose Up
ALTER TABLE hex_chat_messages ADD COLUMN IF NOT EXISTS model_load_nanos BIGINT NOT NULL DEFAULT 0;
ALTER TABLE hex_chat_messages ADD COLUMN IF NOT EXISTS prompt_eval_nanos BIGINT NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE hex_chat_messages DROP COLUMN IF EXISTS prompt_eval_nanos;
ALTER TABLE hex_chat_messages DROP COLUMN IF EXISTS model_load_nanos;
