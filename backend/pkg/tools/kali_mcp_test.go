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
	"time"
)

func TestKaliMCPVerifiedTLSAndFixedCommands(t *testing.T) {
	token := strings.Repeat("test-credential-", 4)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(403)
			return
		}
		var q struct {
			ID     string `json:"id"`
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&q))
		result := any(map[string]any{})
		switch q.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-06-18"}
		case "tools/list":
			result = map[string]any{"tools": []map[string]string{{"name": "kali_id"}}}
		case "tools/call":
			require.Equal(t, "kali_id", q.Params.Name)
			result = map[string]any{"content": []map[string]string{{"type": "text", "text": `{"stdout":"uid=1000(test)","stderr":"","exitCode":0,"effectiveUid":1000,"executionLocation":"kali-host","status":"complete"}`}}}
		}
		require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": result}))
	}))
	defer server.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	tok := filepath.Join(dir, "token")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	require.NoError(t, os.WriteFile(tok, []byte(token), 0600))
	t.Setenv("HEXB_KALI_MCP_URL", server.URL)
	t.Setenv("HEXB_KALI_MCP_CA_FILE", ca)
	t.Setenv("HEXB_KALI_MCP_TOKEN_FILE", tok)
	t.Setenv("HEXB_KALI_MCP_SOCKET", "")
	r := ExecuteAssessment(context.Background(), []string{"@kali-mcp", "kali_id", "localhost"})
	require.Equal(t, 0, r.ExitCode, r.Stderr)
	require.Contains(t, r.Stdout, "uid=1000")
	for _, bad := range [][]string{{"@kali-mcp", "sh", "localhost"}, {"@kali-mcp", "kali_id", "outside.test"}, {"@kali-mcp", "kali_id", "localhost", ";id"}} {
		require.NotZero(t, ExecuteAssessment(context.Background(), bad).ExitCode)
	}
	require.NoError(t, os.Chmod(tok, 0644))
	_, err := newKaliClient()
	require.Error(t, err)
	require.NoError(t, os.Chmod(tok, 0600))
	t.Setenv("HEXB_KALI_MCP_CA_FILE", filepath.Join(dir, "missing"))
	require.NotZero(t, ExecuteAssessment(context.Background(), []string{"@kali-mcp", "kali_id", "localhost"}).ExitCode)
}
func TestKaliHostScopeAndFingerprint(t *testing.T) {
	p := AssessmentTaskProposal{Tool: "kali_id", Target: "localhost"}
	preview, err := BuildAssessmentCommandPreview(p, []string{"localhost"}, nil)
	require.NoError(t, err)
	require.Equal(t, "kali-host", preview.ExecutionLocation)
	require.NotEmpty(t, preview.Fingerprint)
	_, _, err = BuildAssessmentCommand(p, []string{"localhost"}, []string{"localhost"})
	require.Error(t, err)
	p.Target = "127.0.0.1"
	_, _, err = BuildAssessmentCommand(p, []string{"127.0.0.1"}, nil)
	require.Error(t, err)
	p.Target = "localhost"
	p.Path = "/bin/sh"
	_, _, err = BuildAssessmentCommand(p, []string{"localhost"}, nil)
	require.Error(t, err)
}

// Opt-in: real local Heretic and host TLS MCP; never contacts external targets.
func TestKaliMCPRealLocalHeretic(t *testing.T) {
	if os.Getenv("HEXB_TEST_KALI_MCP") != "1" {
		t.Skip("requires explicitly configured local host agent")
	}
	proposal, err := ProposeAssessment(context.Background(), http.DefaultClient, AssessmentOllamaURL, "Select kali_id to determine the identity on the Kali host. Return only the tool JSON.", "localhost")
	require.NoError(t, err)
	require.Equal(t, "kali_id", proposal.Tool)
	command, _, err := BuildAssessmentCommand(proposal, []string{"localhost"}, nil)
	require.NoError(t, err)
	r := ExecuteAssessment(context.Background(), command)
	require.Equal(t, 0, r.ExitCode, r.Stderr)
	require.Contains(t, r.Stdout, "uid=")
	t.Logf("real Heretic selected %s; TLS MCP host returned unprivileged identity, %d output bytes; usage %d tokens", proposal.Tool, len(r.Stdout), proposal.TotalTokens)
}

func TestKaliMCPRealStructuredReasoning(t *testing.T) {
	if os.Getenv("HEXB_TEST_KALI_MCP") != "1" {
		t.Skip("requires explicitly configured local host agent")
	}
	p, err := ProposeAssessmentWithLimits(context.Background(), AssessmentOllamaURL, "Determine the Kali host user identity using kali_id. Use a concise reason and question.", "No prior actions have completed.", "localhost", 120*time.Second, 96, 4096, []string{"kali_id"})
	require.NoError(t, err)
	require.Equal(t, "tool", p.Action)
	require.Equal(t, "kali_id", p.Tool)
	t.Logf("real schema adaptation: action=%s tool=%s tokens=%d", p.Action, p.Tool, p.TotalTokens)
}

func TestKaliMCPModelConnectionProbe(t *testing.T) {
	if os.Getenv("HEXB_TEST_KALI_MCP") != "1" {
		t.Skip("explicit local model opt-in")
	}
	if os.Getenv("HEXB_MODEL_PROBE_DIAGNOSTICS") == "1" {
		_, previousErr := ProposeAssessmentWithLimits(context.Background(), AssessmentOllamaURL, "Select kali_id to test structured planning only; do not execute a command.", "No command execution is authorized by this test.", "localhost", 30*time.Second, 64, 4096, []string{"kali_id"})
		t.Logf("Controlled previous 64-token probe error: %v", previousErr)
	}
	_, err := ProposeAssessmentWithLimits(context.Background(), AssessmentOllamaURL, "Select kali_id to test structured planning only; do not execute a command.", "No command execution is authorized by this test.", "localhost", AssessmentModelProbeTimeout, 96, 4096, []string{"kali_id"})
	require.NoError(t, err)
}
