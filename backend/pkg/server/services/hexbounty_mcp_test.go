package services

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hexbounty/pkg/tools"

	"github.com/stretchr/testify/require"
)

func TestHexMCPExecutionRequiresApprovalAndPersistsResult(t *testing.T) {
	db := setupHexWorkspaceDeleteDB(t)
	for _, query := range []string{
		`ALTER TABLE hex_workspace_runs ADD COLUMN authorization_confirmed BOOLEAN NOT NULL DEFAULT FALSE`,
		`CREATE TABLE hex_workspace_approvals (id INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id TEXT,run_id TEXT,user_id INTEGER,action TEXT,command_preview TEXT,command_fingerprint TEXT,status TEXT,agent_decision_id TEXT,created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE hex_workspace_agents (id TEXT PRIMARY KEY, tenant_id TEXT, run_id TEXT, user_id INTEGER, pending_decision_id TEXT, cancel_requested BOOLEAN)`,
		`CREATE TABLE hex_workspace_agent_decisions (id TEXT PRIMARY KEY, tenant_id TEXT, agent_id TEXT, run_id TEXT, state TEXT, requires_approval BOOLEAN, command_fingerprint TEXT)`,
		`CREATE TABLE hex_workspace_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id TEXT,run_id TEXT,user_id INTEGER,event_type TEXT,phase TEXT,severity TEXT,message TEXT,stdout TEXT,stderr TEXT,payload TEXT,created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,
	} {
		require.NoError(t, db.Exec(query).Error)
	}
	seedHexWorkspaceDeleteRun(t, db, "test", "local", 1)
	require.NoError(t, db.Exec(`UPDATE hex_workspace_runs SET target='localhost', allowed_assets='["localhost"]', authorization_confirmed=TRUE`).Error)
	svc := NewHexWorkspaceService(db, "test")
	call := func(body string, approve bool, uid uint64) *httptest.ResponseRecorder {
		c, w := newHexWorkspaceDeleteContext("POST", "local", uid, nil)
		c.Request = httptest.NewRequest("POST", "/", bytes.NewBufferString(body))
		c.Request.Header.Set("Content-Type", "application/json")
		if approve {
			svc.Approve(c)
		} else {
			svc.Execute(c)
		}
		return w
	}
	body := `{"tool":"whoami","target":"localhost"}`
	require.NotEqual(t, 202, call(body, false, 2).Code, "another user cannot execute this run")
	require.NotEqual(t, 202, call(body, false, 1).Code, "approval is mandatory")
	preview, err := tools.BuildAssessmentCommandPreview(
		tools.AssessmentTaskProposal{Tool: "whoami", Target: "localhost"},
		[]string{"localhost"}, nil,
	)
	require.NoError(t, err)
	approvalBody, err := json.Marshal(map[string]any{
		"action": "read-only-continuation", "commandFingerprint": preview.Fingerprint,
		"tool": "whoami", "target": "localhost",
	})
	require.NoError(t, err)
	previewContext, previewRecorder := newHexWorkspaceDeleteContext("POST", "local", 1, nil)
	previewContext.Request = httptest.NewRequest("POST", "/", bytes.NewReader([]byte(body)))
	previewContext.Request.Header.Set("Content-Type", "application/json")
	svc.PreviewCommand(previewContext)
	require.Equal(t, 200, previewRecorder.Code)
	require.Contains(t, previewRecorder.Body.String(), preview.Fingerprint)

	staleApproval, err := json.Marshal(map[string]any{
		"action": "read-only-continuation", "commandFingerprint": strings.Repeat("0", 64),
		"tool": "whoami", "target": "localhost",
	})
	require.NoError(t, err)
	require.NotEqual(t, 201, call(string(staleApproval), true, 1).Code)
	require.Equal(t, 201, call(string(approvalBody), true, 1).Code)
	var storedFingerprint string
	require.NoError(t, db.Raw("SELECT command_fingerprint FROM hex_workspace_approvals WHERE run_id='local'").
		Row().Scan(&storedFingerprint))
	require.Equal(t, preview.Fingerprint, storedFingerprint)
	persistedContext, persistedRecorder := newHexWorkspaceDeleteContext("POST", "local", 1, nil)
	persistedContext.Request = httptest.NewRequest("POST", "/", bytes.NewReader([]byte(body)))
	persistedContext.Request.Header.Set("Content-Type", "application/json")
	svc.PreviewCommand(persistedContext)
	require.Contains(t, persistedRecorder.Body.String(), `"approved":true`)
	require.NotEqual(t, 202, call(`{"tool":"uname","target":"localhost"}`, false, 1).Code)
	require.Equal(t, 202, call(body, false, 1).Code)
	require.Eventually(t, func() bool { svc.mu.RLock(); defer svc.mu.RUnlock(); return len(svc.executions) == 0 }, 5*time.Second, 10*time.Millisecond)
	require.NotEqual(t, 202, call(body, false, 1).Code, "the same authenticated approval cannot be replayed")
	var approvalStatus string
	require.NoError(t, db.Raw("SELECT status FROM hex_workspace_approvals WHERE run_id='local'").
		Row().Scan(&approvalStatus))
	require.Equal(t, "consumed", approvalStatus)
	events := svc.eventsAfter("local", 0)
	require.GreaterOrEqual(t, len(events), 3)
	replayRejection := events[len(events)-1]
	require.Equal(t, "audit", replayRejection.EventType)
	require.Contains(t, string(replayRejection.Payload), `"reason":"approval_replayed"`)
	completion := events[len(events)-2]
	require.NotEmpty(t, completion.Stdout)
	require.Contains(t, string(completion.Payload), `"exitCode":0`)
	t.Logf("persisted actual result: %s", completion.Stdout)
}
