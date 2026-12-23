package tools

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLabModelSelectionFailsClosed(t *testing.T) {
	t.Setenv("HEXB_OLLAMA_VIA_KALI_MCP", "")
	cases := []struct {
		name, content, finish string
		pass                  bool
	}{
		{"valid", `{"action":"tool","tool":"lab_curl","reason":"Inspect response headers","question":"HTTP status"}`, "stop", true},
		{"shell_fields", `{"action":"tool","tool":"lab_curl","reason":"x","question":"q","shell":"id"}`, "stop", false},
		{"unavailable_tool", `{"action":"tool","tool":"lab_nmap","reason":"x","question":"q"}`, "stop", false},
		{"multiple_objects", `{"action":"tool","tool":"lab_curl","reason":"x","question":"q"}{}`, "stop", false},
		{"truncated", `{"action":"tool","tool":"lab_curl","reason":"x","question":"q"}`, "length", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, "/v1/chat/completions", r.URL.Path)
				var sent map[string]any
				require.NoError(t, json.NewDecoder(r.Body).Decode(&sent))
				require.Equal(t, float64(96), sent["max_tokens"])
				_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"finish_reason": tc.finish, "message": map[string]string{"content": tc.content}}}, "usage": map[string]int{"prompt_tokens": 100, "completion_tokens": 30}})
			}))
			defer server.Close()
			t.Setenv("HEXB_OLLAMA_SERVER_URL", server.URL)
			plan, err := ProposeLabAssessment(context.Background(), "Inspect the authorized fixture", "127.0.0.1", []string{"lab_curl"})
			if tc.pass {
				require.NoError(t, err)
				require.Equal(t, "lab_curl", plan.Tool)
				require.Equal(t, 130, plan.PromptTokens+plan.OutputTokens)
			} else {
				require.Error(t, err)
			}
		})
	}
}
func TestLabAdaptersCannotBypassRegistryViaLegacyExecutor(t *testing.T) {
	for _, name := range []string{"lab_nmap", "lab_curl", "lab_openssl", "lab_nuclei"} {
		_, _, err := BuildAssessmentCommand(AssessmentTaskProposal{Tool: name, Target: "127.0.0.1"}, []string{"127.0.0.1"}, nil)
		require.Error(t, err)
	}
}

func TestLabExecutionUsesPrivateTransportNonce(t *testing.T) {
	ids := make(chan string, 1)
	token := "isolated-only-host-credential-1234567890"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "Bearer "+token, r.Header.Get("Authorization"))
		var req struct {
			ID     string `json:"id"`
			Method string `json:"method"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		var result any = map[string]any{}
		switch req.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-06-18"}
		case "tools/list":
			result = map[string]any{"tools": []map[string]string{{"name": "lab_execute"}}}
		case "tools/call":
			ids <- req.ID
			result = map[string]any{"content": []map[string]string{{"type": "text", "text": `{"status":"complete"}`}}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	defer server.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca")
	secret := filepath.Join(dir, "token")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	require.NoError(t, os.WriteFile(secret, []byte(token), 0600))
	t.Setenv("HEXB_KALI_MCP_URL", server.URL)
	t.Setenv("HEXB_KALI_MCP_SOCKET", "")
	t.Setenv("HEXB_KALI_MCP_CA_FILE", ca)
	t.Setenv("HEXB_KALI_MCP_TOKEN_FILE", secret)
	_, err := CallKaliLab(context.Background(), "lab_execute", map[string]any{"operationId": "public-operation-id"}, "public-operation-id")
	require.NoError(t, err)
	received := <-ids
	require.Len(t, received, 32)
	require.NotEqual(t, "public-operation-id", received)
}

func TestStructuredWorkflowRejectsScopeFlagsAndCycles(t *testing.T) {
	allowed := map[string]bool{"lab_curl": true, "lab_nmap": true}
	valid := `{"steps":[{"tool":"lab_curl","reason":"Inspect headers","dependsOn":[]},{"tool":"lab_nmap","reason":"Inspect approved ports","dependsOn":[0]}],"summary":"Bounded observation workflow"}`
	plan, err := DecodeLabWorkflow(valid, allowed, 4)
	require.NoError(t, err)
	require.Len(t, plan.Steps, 2)
	for _, raw := range []string{
		`{"steps":[{"tool":"shell","reason":"x","dependsOn":[]}],"summary":"bad tool"}`,
		`{"steps":[{"tool":"lab_curl","reason":"x","dependsOn":[0]}],"summary":"self cycle"}`,
		`{"steps":[{"tool":"lab_curl","reason":"x","dependsOn":[],"target":"outside.example"}],"summary":"scope expansion"}`,
		valid + `{}`, `{"steps":null,"summary":"invalid null"}`,
	} {
		_, err := DecodeLabWorkflow(raw, allowed, 4)
		require.Error(t, err, raw)
	}
	_, err = DecodeLabWorkflow(valid, allowed, 1)
	require.Error(t, err)
}

func TestWebsitePlanningAllowsReviewedAdaptersAndNeverControlRPCs(t *testing.T) {
	t.Setenv("HEXB_OLLAMA_VIA_KALI_MCP", "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&request))
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]string{"content": `{"steps":[{"tool":"lab_web","reason":"Inspect approved HTTP metadata","dependsOn":[]},{"tool":"lab_browser","reason":"Capture permitted offline DOM evidence","dependsOn":[0]}],"summary":"Owned website inspection"}`}}}, "usage": map[string]int{"prompt_tokens": 100, "completion_tokens": 60}})
	}))
	defer server.Close()
	t.Setenv("HEXB_OLLAMA_SERVER_URL", server.URL)
	plan, err := ProposeLabWorkflow(context.Background(), "Inspect owned website", "127.0.0.1", []string{"lab_web", "lab_browser", "lab_replay", "lab_train", "lab_naabu", "lab_whatweb", "lab_ffuf", "lab_feroxbuster"}, json.RawMessage(`{}`), 4)
	require.NoError(t, err)
	require.Len(t, plan.Steps, 2)
	_, err = ProposeLabWorkflow(context.Background(), "No authority grant", "127.0.0.1", []string{"lab_web_import"}, json.RawMessage(`{}`), 1)
	require.Error(t, err)
	_, err = DecodeLabWorkflow(`{"steps":[{"tool":"lab_web_import","reason":"Cannot authorize","dependsOn":[]}],"summary":"invalid"}`, map[string]bool{"lab_web": true}, 1)
	require.Error(t, err)
}

func TestApprovedCapabilityWorkflowRemainsProposalOnly(t *testing.T) {
	t.Setenv("HEXB_OLLAMA_VIA_KALI_MCP", "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]string{"content": `{"steps":[{"tool":"lab_privileged","reason":"Use separately approved loopback diagnostic","dependsOn":[]}],"summary":"Reviewed capability proposal"}`}}}, "usage": map[string]int{"prompt_tokens": 100, "completion_tokens": 40}})
	}))
	defer server.Close()
	t.Setenv("HEXB_OLLAMA_SERVER_URL", server.URL)
	plan, err := ProposeLabWorkflow(context.Background(), "Use existing approved capability", "127.0.0.1", []string{"lab_privileged"}, json.RawMessage(`{}`), 1)
	require.NoError(t, err)
	require.Equal(t, "lab_privileged", plan.Steps[0].Tool)
	for _, name := range []string{"privileged_approve", "operator_terminal", "sudo", "shell"} {
		_, err = ProposeLabWorkflow(context.Background(), "Forbidden control action", "127.0.0.1", []string{name}, json.RawMessage(`{}`), 1)
		require.Error(t, err)
	}
}
