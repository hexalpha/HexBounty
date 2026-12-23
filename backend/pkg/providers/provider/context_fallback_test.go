package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func fallbackPayload(content string) map[string]any {
	return map[string]any{"model": qwen3LocalModel, "max_tokens": 512, "messages": []any{
		map[string]any{"role": "system", "content": "Preserve scope: http://127.0.0.1:3000 only."},
		map[string]any{"role": "user", "content": content},
	}}
}

func TestConservativeBoundCoversRenderedBytesIncludingToolsAndUnicode(t *testing.T) {
	for _, text := range []string{"READY", strings.Repeat("x", 2041), "नमस्ते 世界 😀\n\"\\\t<>&", strings.Repeat("\x00", 200)} {
		p := fallbackPayload(text)
		p["tools"] = []any{map[string]any{"type": "function", "function": map[string]any{"name": "terminal", "parameters": map[string]any{"type": "object", "properties": map[string]any{"input": map[string]any{"type": "string"}}}}}}
		p["messages"] = append(p["messages"].([]any), map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"id": "c1", "function": map[string]any{"name": "terminal", "arguments": `{"input":"whoami"}`}}}}, map[string]any{"role": "tool", "tool_call_id": "c1", "content": text})
		bound, err := conservativeRequestBound(p)
		require.NoError(t, err)
		// An intentionally pessimistic independent text rendering: fixed tool
		// instructions plus content, per-message wrappers and function JSON.
		rendered := strings.Repeat("T", 1500)
		schemas, _ := json.MarshalIndent(p["tools"], "", " ")
		rendered += string(schemas)
		for _, value := range p["messages"].([]any) {
			m := value.(map[string]any)
			rendered += "<|im_start|>" + m["role"].(string) + "\n"
			if c, ok := m["content"].(string); ok {
				rendered += c
			}
			if calls, ok := m["tool_calls"]; ok {
				raw, _ := json.MarshalIndent(calls, "", " ")
				rendered += "<tool_call>" + string(raw) + "</tool_call>"
			}
			rendered += "<|im_end|>\n"
		}
		rendered += "<|im_start|>assistant\n"
		require.GreaterOrEqual(t, bound, len([]byte(rendered))+2, "one token per rendered byte is the BPE worst case")
		withoutTools := fallbackPayload(text)
		base, err := conservativeRequestBound(withoutTools)
		require.NoError(t, err)
		require.Greater(t, bound, base)
	}
}

func TestContextTransportMissingMalformedTokenizerFallsBackWithoutDownloading(t *testing.T) {
	for _, failure := range []string{"missing", "malformed", "trailing_json", "empty_prompt", "empty_tokens", "invalid_ids", "null_ids", "string_ids"} {
		t.Run(failure, func(t *testing.T) {
			generations, probes := 0, 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/apply-template", "/tokenize":
					probes++
					switch {
					case failure == "missing":
						w.WriteHeader(404)
					case failure == "malformed":
						io.WriteString(w, "not JSON")
					case failure == "trailing_json":
						io.WriteString(w, `{"prompt":"READY"} trailing garbage`)
					case failure == "empty_prompt":
						io.WriteString(w, `{"prompt":""}`)
					case r.URL.Path == "/apply-template":
						io.WriteString(w, `{"prompt":"READY"}`)
					case failure == "invalid_ids":
						io.WriteString(w, `{"tokens":[-1]}`)
					case failure == "null_ids":
						io.WriteString(w, `{"tokens":[null]}`)
					case failure == "string_ids":
						io.WriteString(w, `{"tokens":["1"]}`)
					default:
						io.WriteString(w, `{"tokens":[]}`)
					}
				case "/v1/chat/completions":
					generations++
					var p map[string]any
					require.NoError(t, json.NewDecoder(r.Body).Decode(&p))
					bound, err := conservativeRequestBound(p)
					require.NoError(t, err)
					require.LessOrEqual(t, bound, 14500)
					require.Equal(t, float64(512), p["max_tokens"])
					io.WriteString(w, `{}`)
				default:
					t.Errorf("unexpected request; runtime must never download tokenizer assets: %s", r.URL.Path)
				}
			}))
			defer server.Close()
			for restart := 0; restart < 2; restart++ {
				guard := &ContextBudgetTransport{Origin: server.URL + "/v1", Window: 16384}
				require.NoError(t, guard.Initialize(t.Context(), qwen3LocalModel))
				client := &http.Client{Transport: guard}
				raw, _ := json.Marshal(fallbackPayload("READY"))
				response, err := client.Post(server.URL+"/v1/chat/completions", "application/json", bytes.NewReader(raw))
				require.NoError(t, err)
				response.Body.Close()
			}
			require.Equal(t, 2, generations)
			require.GreaterOrEqual(t, probes, 2)
		})
	}
}

func TestContextTransportFallbackCompactsBeforeRefusingAndKeepsScope(t *testing.T) {
	for _, protected := range []bool{false, true} {
		generations := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/chat/completions" {
				w.WriteHeader(503)
				return
			}
			generations++
			var p map[string]any
			require.NoError(t, json.NewDecoder(r.Body).Decode(&p))
			messages := p["messages"].([]any)
			require.Contains(t, messages[0].(map[string]any)["content"], "127.0.0.1:3000")
			require.Equal(t, "run exactly whoami", messages[1].(map[string]any)["content"])
			require.Contains(t, messages[2].(map[string]any)["content"], "truncated for context budget")
			n, err := conservativeRequestBound(p)
			require.NoError(t, err)
			require.LessOrEqual(t, n, 14500)
			io.WriteString(w, `{}`)
		}))
		p := fallbackPayload("run exactly whoami")
		if protected {
			p["messages"].([]any)[0].(map[string]any)["content"] = strings.Repeat("protected scope ", 3000)
		}
		p["messages"] = append(p["messages"].([]any), map[string]any{"role": "tool", "content": strings.Repeat("verbose output ", 5000)})
		raw, _ := json.Marshal(p)
		client := &http.Client{Transport: &ContextBudgetTransport{Origin: server.URL + "/v1", Window: 16384}}
		response, err := client.Post(server.URL+"/v1/chat/completions", "application/json", bytes.NewReader(raw))
		if protected {
			require.ErrorIs(t, err, ErrContextBudget)
			require.Zero(t, generations)
		} else {
			require.NoError(t, err)
			response.Body.Close()
			require.Equal(t, 1, generations)
		}
		server.Close()
	}
}

func TestContextTransportStartupPrefersExactAndRecoversAfterOutage(t *testing.T) {
	unavailable := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if unavailable {
			w.WriteHeader(503)
			return
		}
		if r.URL.Path == "/apply-template" {
			io.WriteString(w, `{"prompt":"READY"}`)
			return
		}
		require.Equal(t, "/tokenize", r.URL.Path)
		_ = json.NewEncoder(w).Encode(map[string]any{"tokens": make([]int, 2041)})
	}))
	defer server.Close()
	guard := &ContextBudgetTransport{Origin: server.URL + "/v1", Window: 16384}
	require.NoError(t, guard.Initialize(t.Context(), qwen3LocalModel))
	req, _ := http.NewRequestWithContext(context.Background(), "POST", server.URL, nil)
	_, mode, err := guard.measure(req, fallbackPayload("READY"))
	require.NoError(t, err)
	require.Equal(t, "conservative_fallback", mode)
	unavailable = false
	guard.mu.Lock()
	guard.unavailableTil = time.Time{}
	guard.mu.Unlock()
	n, mode, err := guard.measure(req, fallbackPayload("READY"))
	require.NoError(t, err)
	require.Equal(t, "llama_cpp", mode)
	require.Equal(t, 2041, n)
}

func TestConservativeBoundFailsClosedForUnvalidatedInputs(t *testing.T) {
	for _, mutate := range []func(map[string]any){
		func(p map[string]any) { p["model"] = "unvalidated-model" },
		func(p map[string]any) { p["chat_template"] = "custom" },
		func(p map[string]any) {
			p["messages"].([]any)[1].(map[string]any)["content"] = []any{map[string]any{"type": "image_url"}}
		},
	} {
		p := fallbackPayload("READY")
		mutate(p)
		_, err := conservativeRequestBound(p)
		require.Error(t, err)
	}
}

func TestContextTransportLiveQwenByteBound(t *testing.T) {
	if os.Getenv("HEXB_LLM_TOKENIZER_LIVE_TEST") != "1" {
		t.Skip("explicit read-only local llama.cpp tokenizer integration opt-in required")
	}
	origin := "http://192.168.23.1:8001"
	guard := &ContextBudgetTransport{Origin: origin + "/v1", Window: 16384}
	for _, text := range []string{"READY", "नमस्ते 世界 😀\n\"\\\t<>&", strings.Repeat("command evidence ", 5000)} {
		p := fallbackPayload(text)
		p["tools"] = []any{map[string]any{"type": "function", "function": map[string]any{"name": "terminal", "description": "Approved local command", "parameters": map[string]any{"type": "object", "properties": map[string]any{"input": map[string]any{"type": "string"}}}}}}
		p["messages"] = append(p["messages"].([]any), map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": "terminal", "arguments": `{"input":"whoami"}`}}}}, map[string]any{"role": "tool", "tool_call_id": "c1", "content": "kali_hex\nHTTP/1.1 200 OK"})
		req, _ := http.NewRequestWithContext(t.Context(), "POST", origin, nil)
		n, err := guard.exactCount(req, p, origin)
		require.NoError(t, err)
		bound, err := conservativeRequestBound(p)
		require.NoError(t, err)
		require.GreaterOrEqual(t, bound, n)
		var rendered struct {
			Prompt string `json:"prompt"`
		}
		require.NoError(t, guard.postJSON(req, http.DefaultTransport, origin+"/apply-template", p, &rendered))
		require.GreaterOrEqual(t, bound, len([]byte(rendered.Prompt))+2)
		t.Logf("real llama.cpp tokenizer: exact=%d conservative_bound=%d rendered_bytes=%d", n, bound, len([]byte(rendered.Prompt)))
	}
}

type tokenizerOutageTransport struct{}

func (tokenizerOutageTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == "/apply-template" || r.URL.Path == "/tokenize" {
		return nil, syscall.ECONNREFUSED
	}
	return http.DefaultTransport.RoundTrip(r)
}

func TestContextTransportLiveFallbackCompletion(t *testing.T) {
	if os.Getenv("HEXB_LLM_TOKENIZER_LIVE_TEST") != "1" {
		t.Skip("explicit local llama.cpp integration opt-in required")
	}
	origin := "http://192.168.23.1:8001"
	guard := &ContextBudgetTransport{Base: tokenizerOutageTransport{}, Origin: origin + "/v1", Window: 16384}
	require.NoError(t, guard.Initialize(t.Context(), qwen3LocalModel))
	p := fallbackPayload("Reply with exactly: READY")
	p["max_tokens"], p["temperature"], p["stream"] = 8, 0, false
	raw, _ := json.Marshal(p)
	start := time.Now()
	client := &http.Client{Transport: guard, Timeout: 90 * time.Second}
	r, err := client.Post(origin+"/v1/chat/completions", "application/json", bytes.NewReader(raw))
	require.NoError(t, err)
	defer r.Body.Close()
	require.Equal(t, http.StatusOK, r.StatusCode)
	var response struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	require.NoError(t, json.NewDecoder(r.Body).Decode(&response))
	require.NotEmpty(t, response.Choices)
	require.Equal(t, "READY", strings.TrimSpace(response.Choices[0].Message.Content))
	t.Logf("real llama.cpp generation with simulated tokenizer-only outage: HTTP %d, READY, latency=%s", r.StatusCode, time.Since(start))
}
