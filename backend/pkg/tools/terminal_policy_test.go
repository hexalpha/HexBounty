package tools

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"hexbounty/pkg/config"
	"hexbounty/pkg/database"
)

type policyOwnerDB struct {
	database.Querier
	owner int64
	err   error
}

func (db policyOwnerDB) GetFlow(_ context.Context, id int64) (database.Flow, error) {
	return database.Flow{ID: id, UserID: db.owner}, db.err
}

func TestHostTerminalPolicyAuthorizationAndDynamicCommands(t *testing.T) {
	commands := []string{"curl -sS http://127.0.0.1:3000/dynamic-123", "curl -sS http://127.0.0.1:3000/robots.txt | head -50", "printf 'dynamic-command-ok\\n' | grep dynamic", "nmap --version"}
	for _, mode := range []string{"exact", "scoped", "unrestricted"} {
		t.Run(mode, func(t *testing.T) {
			cfg := &config.Config{TerminalBackend: "host-ssh", HostTerminalCommandPolicy: mode}
			executor, err := NewFlowToolsExecutor(policyOwnerDB{owner: 7}, cfg, nil, &Functions{Policy: localPolicy()}, 7, 21)
			require.NoError(t, err)
			policy := ExecutorPolicy(executor)
			require.Equal(t, mode, policy.TerminalCommandPolicy())
			for _, command := range commands {
				args, _ := json.Marshal(map[string]any{"input": command})
				err := policy.validateCall(TerminalToolName, args)
				if mode == "unrestricted" || command == localPolicy().AllowedCommands[1] {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, ErrToolPolicyBlocked)
				}
			}
			for _, tool := range []string{SearchToolName, BrowserToolName, DuckDuckGoToolName} {
				require.ErrorIs(t, policy.validateCall(tool, json.RawMessage(`{}`)), ErrToolPolicyBlocked)
			}
			// Serialized policy carries no runtime authority, even if a client invents a field.
			var forged FlowToolPolicy
			require.NoError(t, json.Unmarshal([]byte(`{"terminal_only":true,"commandMode":"unrestricted","hostTerminal":true}`), &forged))
			require.ErrorIs(t, forged.validateCall(TerminalToolName, json.RawMessage(`{"input":"uname -a"}`)), ErrToolPolicyBlocked)
		})
	}
	cfg := &config.Config{TerminalBackend: "host-ssh", HostTerminalCommandPolicy: "unrestricted"}
	for _, tc := range []struct {
		user, owner int64
		err         error
	}{{0, 0, nil}, {7, 8, nil}, {7, 7, errors.New("database unavailable")}} {
		_, err := NewFlowToolsExecutor(policyOwnerDB{owner: tc.owner, err: tc.err}, cfg, nil, nil, tc.user, 21)
		require.ErrorIs(t, err, ErrToolPolicyBlocked)
	}
	_, err := NewFlowToolsExecutor(nil, cfg, nil, nil, 7, 21)
	require.ErrorIs(t, err, ErrToolPolicyBlocked)
	cfg.TerminalBackend = "docker"
	executor, err := NewFlowToolsExecutor(nil, cfg, nil, &Functions{Policy: localPolicy()}, 7, 21)
	require.NoError(t, err)
	require.ErrorIs(t, ExecutorPolicy(executor).validateCall(TerminalToolName, json.RawMessage(`{"input":"uname -a"}`)), ErrToolPolicyBlocked)
}

func TestHostTerminalPolicyScopedPreservesExistingBehavior(t *testing.T) {
	p := bindHostCommandPolicy(&Functions{Policy: &FlowToolPolicy{ExternalSearchDisabled: true}}, &config.Config{TerminalBackend: "host-ssh", HostTerminalCommandPolicy: "scoped"}, 7).Policy
	require.NoError(t, p.validateCall(TerminalToolName, json.RawMessage(`{"input":"printf hello | head -1"}`)))
	require.ErrorIs(t, p.validateCall(SearchToolName, json.RawMessage(`{}`)), ErrToolPolicyBlocked)
}

type hostAuditLog struct {
	executorToolCallLog
	args json.RawMessage
}

func (l *hostAuditLog) PutLog(ctx context.Context, id, name string, args json.RawMessage, task, subtask *int64) (int64, error) {
	l.args = append(json.RawMessage(nil), args...)
	return l.executorToolCallLog.PutLog(ctx, id, name, args, task, subtask)
}

func TestHostTerminalCommandAuditPersistsAndRedacts(t *testing.T) {
	cfg := &config.Config{TerminalBackend: "host-ssh", HostTerminalCommandPolicy: "unrestricted"}
	executor, err := NewFlowToolsExecutor(policyOwnerDB{owner: 7}, cfg, nil, nil, 7, 21)
	require.NoError(t, err)
	local := executor.(*flowToolsExecutor)
	logs := &hostAuditLog{}
	ce := &customExecutor{policy: local.ToolPolicy(), flowID: 21, userID: 7, replacer: local.replacer, tclp: logs,
		handlers: map[string]ExecutorHandler{TerminalToolName: func(_ context.Context, _ string, args json.RawMessage) (string, error) {
			require.Contains(t, string(args), "dynamic-command-ok")
			return "dynamic-command-ok\n[exit code: 7]", nil
		}}}
	result, err := ce.Execute(t.Context(), 1, "audit-1", TerminalToolName, TerminalToolName, "", json.RawMessage(`{"input":"printf 'dynamic-command-ok\\n' | grep dynamic"}`))
	require.NoError(t, err)
	require.NotContains(t, result, "host terminal audit", "model and PTY output contract is unchanged")
	var record struct {
		Audit hostCommandAudit `json:"host_terminal_audit"`
	}
	require.NoError(t, json.Unmarshal(logs.args, &record))
	require.Equal(t, int64(21), record.Audit.FlowID)
	require.Equal(t, int64(7), record.Audit.OperatorID)
	require.Equal(t, "unrestricted", record.Audit.PolicyMode)
	require.WithinDuration(t, time.Now(), record.Audit.Timestamp, time.Minute)
	require.Contains(t, logs.success[0], `"exit_status":7`)
	require.Contains(t, logs.success[0], `"state":"failed"`)
	// Exercise existing configured secret redaction without outputting test material.
	safe := ce.redactAudit("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.abcdefghijklmnopqrstuvwxyz0123456789")
	require.NotContains(t, safe, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.")
}

func TestHostTerminalCommandAuditDoesNotTrustSummaryExitCodes(t *testing.T) {
	ce := &customExecutor{}
	audit := &hostCommandAudit{FlowID: 21, OperatorID: 7, PolicyMode: "unrestricted"}
	result := ce.finishHostAudit(t.Context(), audit, "summary says [exit code: 0]", false, "real stderr\n[exit code: 7]")
	require.NotNil(t, audit.ExitStatus)
	require.Equal(t, 7, *audit.ExitStatus)
	require.Contains(t, result, `"exit_status":7`)
	require.Equal(t, "failed", audit.State)
}
