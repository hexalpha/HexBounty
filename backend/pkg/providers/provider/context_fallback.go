package provider

import (
	"encoding/json"
	"errors"
	"unicode/utf8"
)

const qwen3LocalModel = "heretic-org/Qwen3-4B-Instruct-2507-heretic"

// conservativeRequestBound is deliberately NOT a chars/4 token estimate.
// Qwen's text byte-level BPE cannot produce more tokens than input bytes.
// Bound the standard Qwen3 chat rendering by the complete ASCII-escaped,
// indented wire JSON, plus 2048 bytes for the fixed template/tool preamble,
// 256 per message/tool/call for wrappers, and 32 for special/generation tokens.
// JSON includes system/user text, tool schemas, results, reasoning, function
// names/arguments and formatting options. Unicode/surrogate escaping and JSON
// punctuation only overcount their raw-text equivalents. Never extend this
// profile to another model/template without validating its framing bound.
//
// Reference template: Qwen/Qwen3-4B-Instruct-2507 tokenizer_config.json.
// No vocabulary, model weights, network fetch or runtime file is needed.
func conservativeRequestBound(payload map[string]any) (int, error) {
	if payload["model"] != qwen3LocalModel {
		return 0, errors.New("no validated byte-bound profile for this model")
	}
	for _, field := range []string{"chat_template", "chat_template_kwargs", "images", "audio", "modalities"} {
		if _, exists := payload[field]; exists {
			return 0, errors.New("unsupported fallback template or modality")
		}
	}
	messages, ok := payload["messages"].([]any)
	if !ok || len(messages) == 0 {
		return 0, errors.New("fallback requires text messages")
	}
	calls := 0
	for _, item := range messages {
		message, ok := item.(map[string]any)
		if !ok {
			return 0, errors.New("invalid fallback message")
		}
		if content := message["content"]; content != nil {
			if _, ok := content.(string); !ok {
				return 0, errors.New("fallback accepts only text content")
			}
		}
		if list, ok := message["tool_calls"].([]any); ok {
			calls += len(list)
		}
	}
	tools, _ := payload["tools"].([]any)
	raw, err := json.MarshalIndent(payload, "", " ")
	if err != nil {
		return 0, errors.New("invalid fallback JSON")
	}
	// Count JSON ensure_ascii=True size without ever persisting the payload.
	size := 0
	for len(raw) > 0 {
		r, n := utf8.DecodeRune(raw)
		raw = raw[n:]
		switch {
		case r <= 127:
			size++
		case r <= 0xffff:
			size += 6 // \uXXXX
		default:
			size += 12 // UTF-16 surrogate pair
		}
	}
	return size + 2048 + 256*(len(messages)+len(tools)+calls) + 32, nil
}
