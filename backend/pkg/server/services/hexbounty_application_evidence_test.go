package services

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
)

func TestApplicationEvidenceReportIdempotencyOwnerAndIntegrity(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	seedHexWorkspaceReportRun(t, db, "tenant-a", "application-run", 1)
	svc := NewHexWorkspaceService(db, "tenant-a")
	digest := strings.Repeat("a", 64)
	raw := json.RawMessage(`{"application":"burp","status":"passed","sha256":"` + digest + `","testedAt":1,"result":{"connected":true}}`)
	for i := 0; i < 2; i++ {
		c, w := newHexWorkspaceReportContext("POST", "/", 1, []string{"hex.reports.create"}, "")
		svc.createApplicationReceiptReport(c, "application-run", "example.test", raw, map[string]any{"sha256": digest})
		require.Contains(t, []int{200, 201}, w.Code, w.Body.String())
	}
	var count int
	require.NoError(t, db.Raw(`SELECT count(*) FROM hex_workspace_reports`).Count(&count).Error)
	require.Equal(t, 1, count)
	for _, uid := range []uint64{1, 2} {
		c, w := newHexWorkspaceReportContext("GET", "/", uid, nil, "")
		svc.operatorEvidence(c, "application-run", nil, "application-"+digest)
		if uid == 1 {
			require.Equal(t, 200, w.Code)
			require.Contains(t, w.Body.String(), `"evidenceIntegrityValid":true`)
		} else {
			require.Equal(t, 400, w.Code)
		}
	}
	var row struct{ Invocation string }
	require.NoError(t, db.Raw(`SELECT invocation FROM hex_workspace_lab_executions`).Scan(&row).Error)
	changed := strings.Replace(row.Invocation, `connected\":true`, `connected\":false`, 1)
	require.NotEqual(t, row.Invocation, changed)
	require.NoError(t, db.Exec(`UPDATE hex_workspace_lab_executions SET invocation=?`, changed).Error)
	c, w := newHexWorkspaceReportContext("GET", "/", 1, nil, "")
	svc.operatorEvidence(c, "application-run", nil, "application-"+digest)
	require.Equal(t, 400, w.Code)
}

func TestTerminalEvidenceOfflineRedactedIntegrity(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	svc := NewHexWorkspaceService(db, "tenant-a")
	t.Setenv("HEXB_OPERATOR_MCP_TOKEN_FILE", "/nonexistent")
	content := "redacted terminal output"
	digest := sha256.Sum256([]byte(content))
	raw, _ := json.Marshal(map[string]any{"id": "terminal-owned", "status": "complete", "result": map[string]any{"stdout": content, "evidenceChecksum": hex.EncodeToString(digest[:])}})
	c, _ := newHexWorkspaceReportContext("GET", "/", 1, nil, "")
	require.NoError(t, svc.persistLabOperation(c, "owned", raw))
	c, w := newHexWorkspaceReportContext("GET", "/", 1, nil, "")
	svc.operatorEvidence(c, "owned", nil, "terminal-owned")
	require.Equal(t, 200, w.Code)
	c, w = newHexWorkspaceReportContext("GET", "/", 2, nil, "")
	svc.operatorEvidence(c, "owned", nil, "terminal-owned")
	require.Equal(t, 400, w.Code)
}
