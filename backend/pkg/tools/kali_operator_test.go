package tools

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"github.com/stretchr/testify/require"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOperatorMCPUsesSeparateCredentialAndPath(t *testing.T) {
	token := strings.Repeat("operator-only-", 4)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/operator/mcp", r.URL.Path)
		require.Equal(t, "Bearer "+token, r.Header.Get("Authorization"))
		var q map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&q))
		params := q["params"].(map[string]any)
		require.Equal(t, "operator_terminal", params["name"])
		reply := `{"sessions":[]}`
		if params["arguments"].(map[string]any)["action"] == "native" {
			encoded, _ := json.Marshal(map[string]string{"outputBase64": strings.Repeat("A", 100000)})
			reply = string(encoded)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q["id"], "result": map[string]any{"content": []map[string]string{{"type": "text", "text": reply}}}})
	}))
	defer server.Close()
	root := t.TempDir()
	ca := filepath.Join(root, "ca")
	tok := filepath.Join(root, "operator")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	require.NoError(t, os.WriteFile(tok, []byte(token), 0600))
	t.Setenv("HEXB_KALI_MCP_URL", server.URL)
	t.Setenv("HEXB_KALI_MCP_CA_FILE", ca)
	t.Setenv("HEXB_KALI_MCP_SOCKET", "")
	t.Setenv("HEXB_KALI_MCP_TOKEN_FILE", "/missing-normal-token")
	t.Setenv("HEXB_OPERATOR_MCP_TOKEN_FILE", tok)
	result, err := CallKaliOperator(context.Background(), map[string]any{"action": "list"})
	require.NoError(t, err)
	require.JSONEq(t, `{"sessions":[]}`, string(result))
	large, err := CallKaliOperator(context.Background(), map[string]any{"action": "native", "operation": "read"})
	require.NoError(t, err)
	var native struct {
		Output string `json:"outputBase64"`
	}
	require.NoError(t, json.Unmarshal(large, &native))
	require.Len(t, native.Output, 100000)
	_, err = CallKaliLab(context.Background(), "operator_terminal", nil, "")
	require.Error(t, err)
}

func TestInventoryResponseUsesSupportedBoundAboveSixtyFourKB(t *testing.T) {
	token := strings.Repeat("normal-metadata-", 4)
	blob, _ := json.Marshal(map[string]string{"metadata": strings.Repeat("D", 100000)})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/mcp", r.URL.Path)
		require.Equal(t, "Bearer "+token, r.Header.Get("Authorization"))
		var q map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&q))
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q["id"], "result": map[string]any{"content": []map[string]string{{"type": "text", "text": string(blob)}}}})
	}))
	defer server.Close()
	root := t.TempDir()
	ca := filepath.Join(root, "ca")
	secret := filepath.Join(root, "token")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	require.NoError(t, os.WriteFile(secret, []byte(token), 0600))
	t.Setenv("HEXB_KALI_MCP_URL", server.URL)
	t.Setenv("HEXB_KALI_MCP_CA_FILE", ca)
	t.Setenv("HEXB_KALI_MCP_SOCKET", "")
	t.Setenv("HEXB_KALI_MCP_TOKEN_FILE", secret)
	r, err := DiscoverKaliCapabilities(context.Background(), map[string]any{"limit": 100})
	require.NoError(t, err)
	require.JSONEq(t, string(blob), string(r))
}
