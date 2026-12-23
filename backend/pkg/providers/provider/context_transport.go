package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/sirupsen/logrus"
)

var ErrContextBudget = errors.New("local model context budget refused request")

// ContextBudgetTransport is the final common boundary for all local model
// roles, including summarizers and tool-call continuations. It checks the
// actual OpenAI wire messages and tools with the server's own chat template
// and tokenizer before allowing a generation request onto the network.
type ContextBudgetTransport struct {
	Base   http.RoundTripper
	Origin string
	Window int

	mu             sync.Mutex
	unavailableTil time.Time
	failure        string
}

// Initialize is called while registering the provider, not on the first flow.
// Neither mode needs tokenizer files: exact counts come from llama.cpp, and
// the local text-only bound is compiled into the final application binary.
func (t *ContextBudgetTransport) Initialize(ctx context.Context, model string) error {
	if _, err := t.tokenizerOrigin(); err != nil {
		return err
	}
	if t.Window < 2048 {
		return fmt.Errorf("%w: invalid configured context window", ErrContextBudget)
	}
	probe := map[string]any{"model": model, "messages": []any{map[string]any{"role": "user", "content": "READY"}}}
	_, fallbackErr := conservativeRequestBound(probe)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, t.Origin, nil)
	_, mode, err := t.measure(req, probe)
	if err != nil {
		return err
	}
	logrus.WithContext(ctx).WithFields(logrus.Fields{
		"tokenizer_mode": mode, "fallback_ready": fallbackErr == nil,
		"context_window": t.Window, "input_ceiling": min(14500, t.Window-1536),
		"tokenizer_paths": "/apply-template,/tokenize", "fallback_path": "compiled:provider/context_fallback.go",
	}).Info("local context budget initialized")
	return nil
}

func (t *ContextBudgetTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	if req.Method != http.MethodPost || !strings.HasSuffix(req.URL.Path, "/chat/completions") || t.Window <= 0 {
		return base.RoundTrip(req)
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, (20<<20)+1))
	if err != nil {
		return nil, err
	}
	_ = req.Body.Close()
	if len(raw) > 20<<20 || !utf8.Valid(raw) {
		return nil, fmt.Errorf("%w: invalid or oversized completion JSON", ErrContextBudget)
	}
	var payload map[string]any
	if err = json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("%w: invalid completion JSON", ErrContextBudget)
	}
	output := 512
	key := "max_tokens"
	if n, ok := payload["max_completion_tokens"].(float64); ok {
		output = int(n)
		key = "max_completion_tokens"
	} else if n, ok := payload[key].(float64); ok {
		output = int(n)
	}
	if output < 1 {
		output = 512
	}
	if output > t.Window/4 {
		output = t.Window / 4
	}
	payload[key] = output
	if _, exists := payload["max_tokens"]; exists {
		payload["max_tokens"] = output
	}
	if _, exists := payload["max_completion_tokens"]; exists {
		payload["max_completion_tokens"] = output
	}
	ceiling := min(14500, t.Window-max(output, 1024)-512)
	if ceiling < 1 {
		return nil, fmt.Errorf("%w: no input room", ErrContextBudget)
	}
	tokens, mode, err := t.measure(req, payload)
	if err != nil {
		return nil, err
	}
	original := tokens
	for _, limit := range []int{8192, 4096, 1024, 256} {
		if tokens <= ceiling {
			break
		}
		if !compactWireHistory(payload, limit) {
			continue
		}
		tokens, mode, err = t.measure(req, payload)
		if err != nil {
			return nil, err
		}
	}
	if tokens > ceiling {
		return nil, fmt.Errorf("%w: protected scope, messages or schemas need %d tokens; input ceiling is %d", ErrContextBudget, tokens, ceiling)
	}
	logrus.WithContext(req.Context()).WithFields(logrus.Fields{"tokenizer_mode": mode, "model": payload["model"], "input_tokens": tokens, "output_tokens": output, "input_ceiling": ceiling, "context_window": t.Window, "original_input_tokens": original}).Info("local LLM request budget verified")
	raw, err = json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	copyReq := req.Clone(req.Context())
	copyReq.Body = io.NopCloser(bytes.NewReader(raw))
	copyReq.ContentLength = int64(len(raw))
	copyReq.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil }
	return base.RoundTrip(copyReq)
}

func (t *ContextBudgetTransport) tokenizerOrigin() (string, error) {
	origin, err := url.Parse(t.Origin)
	if err != nil || origin == nil || origin.Host == "" || (origin.Scheme != "http" && origin.Scheme != "https") || origin.User != nil {
		return "", fmt.Errorf("%w: invalid tokenizer origin", ErrContextBudget)
	}
	origin.Path, origin.RawPath, origin.RawQuery, origin.Fragment = "", "", "", ""
	return origin.String(), nil
}

func (t *ContextBudgetTransport) measure(req *http.Request, payload map[string]any) (int, string, error) {
	if err := req.Context().Err(); err != nil {
		return 0, "", err
	}
	origin, err := t.tokenizerOrigin()
	if err != nil {
		return 0, "", err
	}
	t.mu.Lock()
	cooldown, category := time.Now().Before(t.unavailableTil), t.failure
	t.mu.Unlock()
	if !cooldown {
		count, exactErr := t.exactCount(req, payload, origin)
		if exactErr == nil {
			return count, "llama_cpp", nil
		}
		if req.Context().Err() != nil {
			return 0, "", req.Context().Err()
		}
		category = exactErr.Error() // contains a fixed category, never bodies/headers/URLs
		t.mu.Lock()
		t.unavailableTil, t.failure = time.Now().Add(10*time.Second), category
		t.mu.Unlock()
		logrus.WithContext(req.Context()).WithField("tokenizer_error", category).Warn("local tokenizer unavailable; evaluating conservative fallback")
	}
	count, err := conservativeRequestBound(payload)
	if err != nil {
		return 0, "", fmt.Errorf("%w: %s; %s", ErrContextBudget, category, err)
	}
	return count, "conservative_fallback", nil
}

func (t *ContextBudgetTransport) exactCount(req *http.Request, payload map[string]any, origin string) (int, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	templateInput := make(map[string]any, len(payload)+1)
	for k, v := range payload {
		templateInput[k] = v
	}
	templateInput["add_generation_prompt"] = true
	var rendered struct {
		Prompt string `json:"prompt"`
	}
	if err := t.postJSON(req, base, origin+"/apply-template", templateInput, &rendered); err != nil {
		return 0, fmt.Errorf("apply_template_%s", err)
	}
	if rendered.Prompt == "" || !utf8.ValidString(rendered.Prompt) {
		return 0, errors.New("template_invalid_prompt")
	}
	var tokenized struct {
		Tokens []*int `json:"tokens"`
	}
	if err := t.postJSON(req, base, origin+"/tokenize", map[string]any{"content": rendered.Prompt, "add_special": true, "parse_special": true, "with_pieces": false}, &tokenized); err != nil {
		return 0, fmt.Errorf("tokenize_%s", err)
	}
	if len(tokenized.Tokens) == 0 {
		return 0, errors.New("tokenizer_empty_tokens")
	}
	for _, id := range tokenized.Tokens {
		if id == nil || *id < 0 {
			return 0, errors.New("tokenizer_invalid_token_id")
		}
	}
	return len(tokenized.Tokens), nil
}

func (t *ContextBudgetTransport) postJSON(parent *http.Request, base http.RoundTripper, endpoint string, input, output any) error {
	raw, err := json.Marshal(input)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent.Context(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if authorization := parent.Header.Get("Authorization"); authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	response, err := base.RoundTrip(req)
	if err != nil {
		category := "transport_failure"
		switch {
		case errors.Is(err, syscall.ECONNREFUSED):
			category = "connection_refused"
		case errors.Is(err, context.DeadlineExceeded):
			category = "timeout"
		case errors.Is(err, syscall.ECONNRESET):
			category = "connection_reset"
		}
		return errors.New(category)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("tokenizer_http_%d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, (8<<20)+1))
	if err != nil || len(body) > 8<<20 || !utf8.Valid(body) || json.Unmarshal(body, output) != nil {
		return errors.New("tokenizer_invalid_json")
	}
	return nil
}

func compactWireHistory(payload map[string]any, limit int) bool {
	messages, _ := payload["messages"].([]any)
	changed := false
	for _, value := range messages {
		m, ok := value.(map[string]any)
		if !ok {
			continue
		}
		role, _ := m["role"].(string)
		// System/developer instructions and every human scope/current task are
		// immutable. Keep assistant tool calls and tool IDs paired as well.
		if role != "tool" && role != "assistant" {
			continue
		}
		if text, ok := m["content"].(string); ok && len(text) > limit {
			m["content"] = budgetExcerpt(text, limit)
			changed = true
		}
		if role == "assistant" {
			for _, key := range []string{"reasoning_content", "reasoning"} {
				if _, ok := m[key]; ok {
					delete(m, key)
					changed = true
				}
			}
		}
	}
	return changed
}

func budgetExcerpt(text string, limit int) string {
	half := limit / 2
	start, end := half, len(text)-half
	for start > 0 && !utf8.RuneStart(text[start]) {
		start--
	}
	for end < len(text) && !utf8.RuneStart(text[end]) {
		end++
	}
	return text[:start] + "\n[...truncated for context budget; complete evidence remains in application logs...]\n" + text[end:]
}
