package custom

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"hexbounty/pkg/config"
	"hexbounty/pkg/providers/pconfig"
	"hexbounty/pkg/providers/provider"

	"github.com/stretchr/testify/require"
)

func TestCustomInitializesContextGuardBeforeAnyFlowAndAfterRestart(t *testing.T) {
	probes, generations := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/apply-template":
			probes++
			w.WriteHeader(503)
		case "/v1/models":
			io.WriteString(w, `{"data":[{"id":"heretic-org/Qwen3-4B-Instruct-2507-heretic"}]}`)
		case "/v1/chat/completions":
			generations++
			var payload map[string]any
			require.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
			require.Equal(t, "heretic-org/Qwen3-4B-Instruct-2507-heretic", payload["model"])
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"id":"x","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"READY"},"finish_reason":"stop"}]}`)
		default:
			t.Errorf("unexpected runtime request: %s", r.URL.Path)
		}
	}))
	defer server.Close()
	for restart := 0; restart < 2; restart++ {
		cfg := &config.Config{LLMServerURL: server.URL + "/v1", LLMServerKey: "test-only", LLMServerModel: "heretic-org/Qwen3-4B-Instruct-2507-heretic", LLMServerContextWindow: 16384}
		pc, err := DefaultProviderConfig(cfg)
		require.NoError(t, err)
		p, err := New(cfg, provider.DefaultProviderNameCustom, pc, nil)
		require.NoError(t, err)
		require.Equal(t, restart+1, probes, "constructor must initialize before a flow exists")
		require.Equal(t, restart, generations)
		response, err := p.Call(t.Context(), pconfig.OptionsTypeSimple, "Reply READY")
		require.NoError(t, err)
		require.Equal(t, "READY", response)
		require.Equal(t, restart+1, probes, "outage cooldown avoids repeated blocking probes")
	}
}
