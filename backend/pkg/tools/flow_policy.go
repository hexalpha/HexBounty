package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"hexbounty/pkg/config"
	"hexbounty/pkg/database"

	"github.com/sirupsen/logrus"
)

// FlowToolPolicy is stored in the existing functions JSON, never inferred
// from model-generated text. A child executor cannot widen its flow's policy.
type FlowToolPolicy struct {
	TerminalOnly            bool     `json:"terminal_only,omitempty"`
	ExternalSearchDisabled  bool     `json:"external_search_disabled,omitempty"`
	ExternalBrowserDisabled bool     `json:"external_browser_disabled,omitempty"`
	DiagnosticOnly          bool     `json:"diagnostic_only,omitempty"`
	AssessmentPlanning      bool     `json:"assessment_planning,omitempty"`
	AssessmentExecution     bool     `json:"assessment_execution,omitempty"`
	AllowedOrigins          []string `json:"allowed_http_origins,omitempty"`
	AllowedCommands         []string `json:"allowed_commands,omitempty"`
	// Runtime-only authority: JSON/prompt data cannot activate host privileges.
	hostTerminal bool
	commandMode  string
	operatorID   int64
}

func (p *FlowToolPolicy) TerminalCommandPolicy() string {
	if p != nil && p.hostTerminal && p.commandMode != "" {
		return p.commandMode
	}
	return "exact"
}

func authorizeHostCommandPolicy(db database.Querier, cfg *config.Config, userID, flowID int64) error {
	if err := cfg.ValidateHostTerminalCommandPolicy(); err != nil {
		return err
	}
	if cfg.HostTerminalPolicyMode() != "unrestricted" {
		return nil
	}
	if db == nil || userID <= 0 || flowID <= 0 {
		return fmt.Errorf("%w: unrestricted host terminal requires an authenticated flow owner", ErrToolPolicyBlocked)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	flow, err := db.GetFlow(ctx, flowID)
	if err != nil || flow.UserID != userID {
		return fmt.Errorf("%w: unrestricted host terminal flow ownership could not be verified", ErrToolPolicyBlocked)
	}
	return nil
}

func bindHostCommandPolicy(functions *Functions, cfg *config.Config, userID int64) *Functions {
	if !cfg.UsesHostSSH() {
		return functions
	}
	result := Functions{}
	if functions != nil {
		result = *functions
	}
	policy := FlowToolPolicy{}
	if result.Policy != nil {
		policy = *result.Policy
	}
	policy.hostTerminal = true
	policy.commandMode = cfg.HostTerminalPolicyMode()
	policy.operatorID = userID
	result.Policy = &policy
	return &result
}

var ErrToolPolicyBlocked = errors.New("flow tool policy blocked")

// InputToolPolicy recognizes the explicit opt-outs supported by the flow UI.
// The original operator instructions remain in history; this persisted policy
// is enforced separately from any model prompt.
func InputToolPolicy(input string, functions *Functions) *Functions {
	lower := strings.ToLower(input)
	command, explicitCommand := ParseExplicitDiagnosticCommand(input)
	assessmentPlanning := IsAssessmentPlanningInput(input)
	terminalOnly := strings.Contains(lower, "use only the original kali host terminal") || strings.Contains(lower, "only terminal execution is allowed")
	noSearch := strings.Contains(lower, "external search") && (strings.Contains(lower, "disabled") || strings.Contains(lower, "no external search"))
	if !terminalOnly && !noSearch && !explicitCommand && !assessmentPlanning {
		return functions
	}
	result := Functions{}
	if functions != nil {
		result = *functions
	}
	policy := FlowToolPolicy{}
	if result.Policy != nil {
		policy = *result.Policy
	}
	policy.TerminalOnly = policy.TerminalOnly || terminalOnly
	policy.ExternalSearchDisabled = policy.ExternalSearchDisabled || noSearch || terminalOnly
	policy.ExternalBrowserDisabled = policy.ExternalBrowserDisabled || terminalOnly || (strings.Contains(lower, "external browser navigation") && strings.Contains(lower, "disabled"))
	if assessmentPlanning {
		policy.AssessmentPlanning = true
		policy.ExternalSearchDisabled = true
		policy.ExternalBrowserDisabled = true
	}
	if explicitCommand {
		policy.TerminalOnly = true
		policy.ExternalSearchDisabled = true
		policy.ExternalBrowserDisabled = true
		policy.DiagnosticOnly = true
		policy.AllowedCommands = nil
		if isAllowedDiagnosticCommand(command) {
			policy.AllowedCommands = []string{command}
		}
	}
	if strings.Contains(input, "http://127.0.0.1:3000") || strings.Contains(input, "http://localhost:3000") {
		policy.AllowedOrigins = []string{"http://127.0.0.1:3000", "http://localhost:3000"}
	}
	if start := strings.Index(lower, "run exactly:"); start >= 0 {
		block := input[start+len("run exactly:"):]
		if end := strings.Index(strings.ToLower(block), "then stop"); end >= 0 {
			block = block[:end]
		}
		var commands []string
		for _, line := range strings.Split(block, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				commands = append(commands, line)
			}
		}
		if len(commands) > 0 {
			policy.AllowedCommands = commands
		}
	}
	result.Policy = &policy
	return &result
}

// IsAssessmentPlanningInput identifies the UI-generated assessment brief. It
// is deliberately based on stable control text, not on arbitrary model text.
func IsAssessmentPlanningInput(input string) bool {
	lower := strings.ToLower(input)
	return strings.Contains(lower, "prepare an evidence-based, authorized security assessment plan") &&
		strings.Contains(lower, "start with planning only") &&
		strings.Contains(lower, "request explicit approval before execution")
}

func flowPolicy(functions *Functions) *FlowToolPolicy {
	if functions == nil {
		return nil
	}
	return functions.Policy
}

func ExecutorPolicy(executor FlowToolsExecutor) *FlowToolPolicy {
	if local, ok := executor.(*flowToolsExecutor); ok && local != nil {
		return local.ToolPolicy()
	}
	return nil
}

// UpdateDiagnosticCommand replaces the one-shot command selected for the next
// explicit prompt while keeping the flow's shared terminal and policy mode.
// The flow worker serializes calls into the same executor/PTY.
func UpdateDiagnosticCommand(executor FlowToolsExecutor, command string) error {
	policy := ExecutorPolicy(executor)
	if policy == nil || !policy.DiagnosticOnly {
		return fmt.Errorf("%w: flow is not an explicit host-command flow", ErrToolPolicyBlocked)
	}
	command = strings.TrimSpace(command)
	if !isAllowedDiagnosticCommand(command) {
		return fmt.Errorf("%w: command is empty or exceeds the explicit command policy", ErrToolPolicyBlocked)
	}
	policy.AllowedCommands = []string{command}
	return nil
}

// ParseAssessmentApproval accepts only an explicit operator approval prefix.
// The command remains exact-match scoped and is never inferred from prose.
func ParseAssessmentApproval(input string) (string, bool) {
	raw := strings.TrimSpace(input)
	lower := strings.ToLower(raw)
	for _, prefix := range []string{"approve command:", "approve:"} {
		if strings.HasPrefix(lower, prefix) {
			command := strings.TrimSpace(raw[len(prefix):])
			if isAllowedDiagnosticCommand(command) {
				return command, true
			}
			return "", true
		}
	}
	return "", false
}

// ApproveAssessmentCommand transitions a planning flow to one exact approved
// terminal command. A later command requires another explicit approval.
func ApproveAssessmentCommand(executor FlowToolsExecutor, command string) error {
	policy := ExecutorPolicy(executor)
	if policy == nil || (!policy.AssessmentPlanning && !policy.AssessmentExecution) {
		return fmt.Errorf("%w: flow is not awaiting assessment approval", ErrToolPolicyBlocked)
	}
	command = strings.TrimSpace(command)
	if !isAllowedDiagnosticCommand(command) {
		return fmt.Errorf("%w: approved command is empty or exceeds the command policy", ErrToolPolicyBlocked)
	}
	policy.AssessmentPlanning = false
	policy.AssessmentExecution = true
	policy.TerminalOnly = true
	policy.ExternalSearchDisabled = true
	policy.ExternalBrowserDisabled = true
	policy.AllowedCommands = []string{command}
	policy.commandMode = "exact"
	return nil
}

func (p *FlowToolPolicy) allowsTool(name string) bool {
	if p == nil {
		return true
	}
	if p.AssessmentPlanning && !p.AssessmentExecution {
		switch name {
		case FinalyToolName, AskUserToolName, ReportResultToolName, SubtaskListToolName, SubtaskPatchToolName,
			HackResultToolName, CodeResultToolName, MaintenanceResultToolName, EnricherResultToolName:
			return true
		default:
			return false
		}
	}
	if p.TerminalOnly {
		switch name {
		case TerminalToolName, FinalyToolName, AskUserToolName, ReportResultToolName, SubtaskListToolName, SubtaskPatchToolName,
			HackResultToolName, CodeResultToolName, MaintenanceResultToolName, EnricherResultToolName:
			return true
		default:
			return false
		}
	}
	if p.ExternalSearchDisabled && (name == SearchToolName || GetToolType(name) == SearchNetworkToolType && name != BrowserToolName) {
		return false
	}
	return name != BrowserToolName || !p.ExternalBrowserDisabled
}

func (p *FlowToolPolicy) validateCall(name string, args json.RawMessage) error {
	if !p.allowsTool(name) {
		return fmt.Errorf("%w: %s is disabled; do not retry", ErrToolPolicyBlocked, name)
	}
	if p == nil {
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(args, &fields); err != nil {
		return err
	}
	if name == TerminalToolName && (p.TerminalOnly || p.hostTerminal) {
		var action TerminalAction
		if err := json.Unmarshal(args, &action); err != nil {
			return fmt.Errorf("%w: invalid terminal arguments", ErrToolPolicyBlocked)
		}
		mode := p.TerminalCommandPolicy()
		// Scoped deliberately retains the pre-existing flow policy checks; it
		// does not claim to sandbox arbitrary shell syntax or resolved targets.
		checkExact := p.DiagnosticOnly || mode == "exact" || mode == "scoped" && p.TerminalOnly
		if checkExact && (action.Detach.Bool() || len(p.AllowedCommands) == 0 || !p.allowsCommand(action.Input)) {
			return fmt.Errorf("%w: terminal command is outside the operator's exact command list; do not retry", ErrToolPolicyBlocked)
		}
	}
	if p.DiagnosticOnly && name == SubtaskPatchToolName {
		return fmt.Errorf("%w: diagnostic-only flows cannot add or modify subtasks", ErrToolPolicyBlocked)
	}
	if name == BrowserToolName && len(p.AllowedOrigins) > 0 {
		var target string
		_ = json.Unmarshal(fields["url"], &target)
		parsed, err := url.Parse(target)
		allowed := false
		if err == nil {
			for _, origin := range p.AllowedOrigins {
				if origin == parsed.Scheme+"://"+parsed.Host {
					allowed = true
				}
			}
		}
		if !allowed {
			return fmt.Errorf("%w: browser origin is not allowed; do not retry", ErrToolPolicyBlocked)
		}
	}
	if p.TerminalOnly && (name == SubtaskListToolName || name == SubtaskPatchToolName) {
		// Local execution needs one execution subtask, never a research plan.
		var tasks []struct {
			Description string `json:"description"`
			Title       string `json:"title"`
		}
		_ = json.Unmarshal(fields["subtasks"], &tasks)
		if name == SubtaskPatchToolName {
			_ = json.Unmarshal(fields["operations"], &tasks)
		}
		if len(tasks) > 3 {
			return fmt.Errorf("%w: at most three execution subtasks are permitted", ErrToolPolicyBlocked)
		}
		for _, t := range tasks {
			s := strings.ToLower(t.Title + " " + t.Description)
			if strings.Contains(s, "research") || strings.Contains(s, "search the web") || strings.Contains(s, "duckduckgo") {
				return fmt.Errorf("%w: research subtasks are disabled", ErrToolPolicyBlocked)
			}
		}
	}
	return nil
}

const maxDiagnosticCommandLength = 128

var diagnosticCommands = map[string]struct{}{
	"whoami": {},
	"pwd":    {},
}

// ParseExplicitDiagnosticCommand recognizes only explicit command prefixes.
// The returned command is still subject to the small diagnostic allowlist.
func ParseExplicitDiagnosticCommand(input string) (command string, explicit bool) {
	raw := strings.TrimSpace(input)
	lower := strings.ToLower(raw)
	var rest string

	for _, prefix := range []string{"run command ", "run comand ", "execute command ", "terminal:"} {
		if strings.HasPrefix(lower, prefix) {
			rest = strings.TrimSpace(raw[len(prefix):])
			explicit = true
			break
		}
	}
	if !explicit {
		for _, prefix := range []string{"run ", "execute "} {
			if strings.HasPrefix(lower, prefix) {
				candidate := strings.TrimSpace(raw[len(prefix):])
				for _, suffix := range []string{" command", " the command"} {
					if strings.HasSuffix(strings.ToLower(candidate), suffix) {
						candidate = strings.TrimSpace(candidate[:len(candidate)-len(suffix)])
						if strings.HasPrefix(strings.ToLower(candidate), "the ") {
							candidate = strings.TrimSpace(candidate[4:])
						}
						rest = candidate
						explicit = true
						break
					}
				}
			}
			if explicit {
				break
			}
		}
	}
	if !explicit && strings.HasPrefix(lower, "execute ") {
		rest = strings.TrimSpace(raw[len("execute "):])
		if isAllowedDiagnosticCommand(unquoteDiagnosticCommand(rest)) ||
			isWrappedDiagnosticCommand(rest) {
			explicit = true
		}
	}
	if !explicit {
		return "", false
	}
	if len(raw) > maxDiagnosticCommandLength || strings.ContainsAny(raw, "\r\n") {
		return "", true
	}

	rest = unquoteDiagnosticCommand(rest)
	if !isAllowedDiagnosticCommand(rest) {
		return "", true
	}
	return rest, true
}

func isWrappedDiagnosticCommand(value string) bool {
	if len(value) < 2 {
		return false
	}
	first, last := value[0], value[len(value)-1]
	return (first == '`' && last == '`') || (first == '"' && last == '"') || (first == '\'' && last == '\'')
}

func unquoteDiagnosticCommand(value string) string {
	value = strings.TrimSpace(value)
	if isWrappedDiagnosticCommand(value) {
		return strings.TrimSpace(value[1 : len(value)-1])
	}
	return value
}

func isAllowedDiagnosticCommand(command string) bool {
	command = strings.TrimSpace(command)
	if command == "" || len(command) > maxDiagnosticCommandLength || strings.ContainsAny(command, "\r\n") {
		return false
	}
	return true
}

func (p *FlowToolPolicy) allowsCommand(command string) bool {
	command = strings.TrimSpace(command)
	for start := range p.AllowedCommands {
		for end := start + 1; end <= len(p.AllowedCommands); end++ {
			for _, separator := range []string{"\n", "; ", " && "} {
				if command == strings.Join(p.AllowedCommands[start:end], separator) {
					return true
				}
			}
		}
	}
	return false
}

func (ce *customExecutor) checkPolicy(ctx context.Context, id, name string, args json.RawMessage) error {
	err := ce.policy.validateCall(name, args)
	if err == nil && ce.policy != nil && ce.policy.DiagnosticOnly && name == TerminalToolName {
		ce.diagnosticMu.Lock()
		if ce.diagnosticUsed {
			err = fmt.Errorf("%w: the diagnostic command has already been executed", ErrToolPolicyBlocked)
		} else {
			ce.diagnosticUsed = true
		}
		ce.diagnosticMu.Unlock()
	}
	if err == nil {
		return nil
	}
	logrus.WithContext(ctx).WithFields(logrus.Fields{"flow_id": ce.flowID, "tool": name}).Warn("flow tool policy blocked")
	if ce.tclp != nil {
		// Persist a block event without storing arbitrary attempted commands.
		safeArgs, _ := json.Marshal(map[string]string{"event": "policy_blocked", "tool": name})
		if logID, logErr := ce.tclp.PutLog(ctx, id, name, safeArgs, ce.taskID, ce.subtaskID); logErr == nil {
			_ = ce.tclp.UpdateLogFailed(ctx, logID, "policy_blocked: tool or command outside flow scope", 0)
		}
	}
	return err
}
