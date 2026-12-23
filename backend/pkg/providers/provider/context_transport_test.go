package provider

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/stretchr/testify/require"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestContextTransportCompactsBeforeEveryCompletion(t *testing.T) {
	for _, role := range []string{"planner", "generator", "primary", "pentester", "continuation", "summarizer", "reporter"} {
		t.Run(role, func(t *testing.T) {
			generations := 0
			var sent map[string]any
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var payload map[string]any
				require.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
				switch r.URL.Path {
				case "/apply-template":
					raw, _ := json.Marshal(payload["messages"])
					schemas, _ := json.Marshal(payload["tools"])
					_ = json.NewEncoder(w).Encode(map[string]string{"prompt": string(raw) + string(schemas)})
				case "/tokenize":
					prompt := payload["content"].(string)
					_ = json.NewEncoder(w).Encode(map[string]any{"tokens": make([]int, (len(prompt)+2)/3)})
				case "/v1/chat/completions":
					generations++
					sent = payload
					w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
				default:
					t.Errorf("unexpected endpoint %s", r.URL.Path)
				}
			}))
			defer server.Close()
			payload := map[string]any{"model": role, "max_tokens": 512, "tools": []any{map[string]any{"type": "function", "function": map[string]any{"name": "terminal", "description": strings.Repeat("schema ", 200)}}}, "messages": []any{
				map[string]any{"role": "system", "content": "No external network. Preserve operator constraints."},
				map[string]any{"role": "user", "content": "Scope http://127.0.0.1:3000 only. Current task: inspect robots.txt."},
				map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": "terminal", "arguments": "{}"}}}},
				map[string]any{"role": "tool", "tool_call_id": "c1", "content": "CONFIRMED_HTTP_200\n" + strings.Repeat("verbose tool evidence ", 5000) + "\nCONFIRMED_END"},
			}}
			raw, _ := json.Marshal(payload)
			require.Greater(t, len(raw)/3, 16384)
			client := &http.Client{Transport: &ContextBudgetTransport{Origin: server.URL, Window: 16384}}
			response, err := client.Post(server.URL+"/v1/chat/completions", "application/json", bytes.NewReader(raw))
			require.NoError(t, err)
			response.Body.Close()
			require.Equal(t, 1, generations)
			messages := sent["messages"].([]any)
			evidence := messages[3].(map[string]any)["content"].(string)
			require.Contains(t, evidence, "truncated for context budget")
			require.Contains(t, evidence, "CONFIRMED_HTTP_200")
			require.Contains(t, evidence, "CONFIRMED_END")
			require.Equal(t, payload["messages"].([]any)[0], messages[0])
			require.Equal(t, payload["messages"].([]any)[1], messages[1])
			raw, _ = json.Marshal(sent["messages"])
			schemas, _ := json.Marshal(sent["tools"])
			require.LessOrEqual(t, (len(raw)+len(schemas)+2)/3, 14500)
		})
	}
}

func TestContextTransportRefusesIrreducibleProtectedScopeAndOutage(t *testing.T) {
	for _, outage := range []bool{false, true} {
		calls := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/chat/completions" {
				calls++
				return
			}
			if outage {
				w.WriteHeader(503)
				return
			}
			if strings.HasSuffix(r.URL.Path, "apply-template") {
				io.WriteString(w, `{"prompt":"large"}`)
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"tokens": make([]int, 17000)})
			}
		}))
		client := &http.Client{Transport: &ContextBudgetTransport{Origin: server.URL, Window: 16384}}
		_, err := client.Post(server.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"messages":[{"role":"user","content":"scope must remain intact"}]}`))
		require.True(t, errors.Is(err, ErrContextBudget))
		require.Zero(t, calls)
		server.Close()
	}
}
