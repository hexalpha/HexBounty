package tools

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
)

// Kept with the existing toolcall audit record; no new storage or raw PTY output
// contract. Only redacted command metadata is added to the persisted record.
type hostCommandAudit struct {
	FlowID     int64     `json:"flow_id"`
	OperatorID int64     `json:"operator_id"`
	PolicyMode string    `json:"policy_mode"`
	Command    string    `json:"command"`
	Timestamp  time.Time `json:"timestamp"`
	ExitStatus *int      `json:"exit_status"`
	State      string    `json:"state"`
}

func (ce *customExecutor) redactAudit(value string) string {
	if ce.replacer == nil {
		return "[redaction unavailable]"
	}
	return ce.replacer.ReplaceString(value)
}

func (ce *customExecutor) prepareHostAudit(name string, args json.RawMessage, started time.Time) (*hostCommandAudit, json.RawMessage) {
	if name != TerminalToolName || ce.policy == nil || !ce.policy.hostTerminal {
		return nil, args
	}
	var action TerminalAction
	if json.Unmarshal(args, &action) != nil {
		return nil, args
	}
	audit := &hostCommandAudit{FlowID: ce.flowID, OperatorID: ce.policy.operatorID,
		PolicyMode: ce.policy.TerminalCommandPolicy(), Command: ce.redactAudit(action.Input), Timestamp: started.UTC(), State: "running"}
	// Redact argument strings with the same application secret patterns before persistence.
	var fields map[string]any
	_ = json.Unmarshal(args, &fields)
	var redact func(any) any
	redact = func(value any) any {
		switch v := value.(type) {
		case string:
			return ce.redactAudit(v)
		case map[string]any:
			for key, item := range v {
				v[key] = redact(item)
			}
			return v
		case []any:
			for i, item := range v {
				v[i] = redact(item)
			}
			return v
		default:
			return value
		}
	}
	redact(fields)
	fields["host_terminal_audit"] = audit
	persisted, _ := json.Marshal(fields)
	return audit, persisted
}

func (ce *customExecutor) finishHostAudit(ctx context.Context, audit *hostCommandAudit, result string, failed bool, executionResult ...string) string {
	if audit == nil {
		return result
	}
	audit.State = "completed"
	raw := result
	if len(executionResult) > 0 {
		raw = executionResult[0]
	}
	// Completion status must come from the actual terminal result, never a
	// summarizer that can remove or paraphrase the shell's exit marker.
	if start := strings.LastIndex(raw, "[exit code: "); start >= 0 {
		if code, _, ok := strings.Cut(raw[start+len("[exit code: "):], "]"); ok {
			if n, err := strconv.Atoi(code); err == nil {
				audit.ExitStatus = &n
				if n != 0 {
					audit.State = "failed"
				}
			}
		}
	}
	if failed || audit.ExitStatus == nil {
		audit.State = "failed_or_unknown"
	}
	data, _ := json.Marshal(audit)
	var exitStatus any
	if audit.ExitStatus != nil {
		exitStatus = *audit.ExitStatus
	}
	logrus.WithContext(ctx).WithFields(logrus.Fields{
		"flow_id": audit.FlowID, "operator_id": audit.OperatorID, "policy_mode": audit.PolicyMode,
		"command": audit.Command, "timestamp": audit.Timestamp, "exit_status": exitStatus, "state": audit.State,
	}).Info("host terminal command audit")
	return ce.redactAudit(result) + "\n[host terminal audit] " + string(data)
}
