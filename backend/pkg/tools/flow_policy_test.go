package tools

import (
	"context"
	"encoding/json"
	"github.com/stretchr/testify/require"
	"github.com/vxcontrol/langchaingo/llms"
	"strings"
	"testing"
)

func localPolicy() *FlowToolPolicy {
	return InputToolPolicy("Use only the original Kali host terminal.\nExternal search and external browser navigation are disabled.\nTarget: http://127.0.0.1:3000\nRun exactly:\nwhoami\ncurl -sS http://127.0.0.1:3000/robots.txt | head -50\nThen stop and report", nil).Policy
}

func TestFlowPolicyBlocksBeforeNetworkAndPersistsEvent(t *testing.T) {
	calls := 0
	log := &executorToolCallLog{}
	executor := &customExecutor{flowID: 17, policy: localPolicy(), tclp: log, handlers: map[string]ExecutorHandler{
		DuckDuckGoToolName: func(context.Context, string, json.RawMessage) (string, error) { calls++; return "unreachable", nil },
	}, definitions: []llms.FunctionDefinition{registryDefinitions[TerminalToolName], registryDefinitions[DuckDuckGoToolName], registryDefinitions[SearchToolName], registryDefinitions[BrowserToolName]}}
	require.Len(t, executor.Tools(), 1)
	_, err := executor.Execute(t.Context(), 1, "blocked-1", DuckDuckGoToolName, DuckDuckGoToolName, "", json.RawMessage(`{"query":"external"}`))
	require.ErrorIs(t, err, ErrToolPolicyBlocked)
	require.Zero(t, calls)
	require.Len(t, log.failed, 1)
	require.Contains(t, log.failed[0], "policy_blocked")
}

func TestFlowPolicyExactCommandsAndPersistence(t *testing.T) {
	p := localPolicy()
	for _, command := range []string{"whoami", strings.Join(p.AllowedCommands, "\n")} {
		args, _ := json.Marshal(map[string]any{"input": command, "detach": false})
		require.NoError(t, p.validateCall(TerminalToolName, args))
	}
	for _, command := range []string{"curl https://duckduckgo.com", "whoami; curl https://google.com", "python3 -c 'import urllib.request'"} {
		args, _ := json.Marshal(map[string]any{"input": command})
		require.ErrorIs(t, p.validateCall(TerminalToolName, args), ErrToolPolicyBlocked)
	}
	raw, err := json.Marshal(&Functions{Policy: p})
	require.NoError(t, err)
	var restored Functions
	require.NoError(t, json.Unmarshal(raw, &restored))
	require.Equal(t, p, restored.Policy)
	parent := &flowToolsExecutor{functions: &Functions{Policy: p}}
	child := &flowToolsExecutor{functions: &Functions{}}
	child.ShareTerminalBackend(parent)
	require.Equal(t, p, child.ToolPolicy())
}

func TestFlowPolicyUnrestrictedSearchRemainsAvailable(t *testing.T) {
	executor := &customExecutor{definitions: []llms.FunctionDefinition{registryDefinitions[SearchToolName], registryDefinitions[BrowserToolName]}}
	require.Len(t, executor.Tools(), 2)
	require.NoError(t, executor.policy.validateCall(SearchToolName, json.RawMessage(`{}`)))
	require.ErrorIs(t, localPolicy().validateCall(SubtaskListToolName, json.RawMessage(`{"subtasks":[{"title":"Research public guides"}]}`)), ErrToolPolicyBlocked)
	require.ErrorIs(t, localPolicy().validateCall(SubtaskListToolName, json.RawMessage(`{"subtasks":[{},{},{},{}]}`)), ErrToolPolicyBlocked)
}

func TestExplicitDiagnosticCommandRecognition(t *testing.T) {
	for _, input := range []string{
		"run command whoami",
		"run comand whoami",
		"execute command whoami",
		"execute `whoami`",
		"terminal: pwd",
		"run whoami command",
		"run the whoami command",
		"execute pwd command",
		"execute the pwd command",
		"run ls command",
		"run the printf 'next' command",
	} {
		command, explicit := ParseExplicitDiagnosticCommand(input)
		require.True(t, explicit, input)
		require.NotEmpty(t, command, input)

		policy := InputToolPolicy(input, nil).Policy
		require.True(t, policy.TerminalOnly, input)
		require.True(t, policy.DiagnosticOnly, input)
		require.Equal(t, []string{command}, policy.AllowedCommands, input)
		require.True(t, policy.ExternalSearchDisabled, input)
		require.True(t, policy.ExternalBrowserDisabled, input)
		for _, blockedTool := range []string{
			SearchToolName,
			BrowserToolName,
			MaintenanceToolName,
			CoderToolName,
			PentesterToolName,
			MemoristToolName,
		} {
			require.False(t, policy.allowsTool(blockedTool), blockedTool)
		}

	}

	for _, input := range []string{
		"Please tell me whoami is",
		"Find a way to identify the current user",
		"Could you check the terminal output?",
	} {
		_, explicit := ParseExplicitDiagnosticCommand(input)
		require.False(t, explicit, input)
		require.Nil(t, InputToolPolicy(input, nil))
	}

}

func TestUpdateDiagnosticCommandChangesTheNextCommand(t *testing.T) {
	policy := InputToolPolicy("run whoami command", nil).Policy
	executor := &flowToolsExecutor{functions: &Functions{Policy: policy}}

	require.NoError(t, UpdateDiagnosticCommand(executor, "ls -la"))
	require.Equal(t, []string{"ls -la"}, policy.AllowedCommands)
}

func TestAssessmentPlanningBlocksExecutionAndRequiresExplicitApproval(t *testing.T) {
	input := "Prepare an evidence-based, authorized security assessment PLAN for the following operator-supplied scope.\nStart with planning only. Present the plan and use the human-input mechanism to request explicit approval before execution."
	policy := InputToolPolicy(input, nil).Policy
	require.True(t, policy.AssessmentPlanning)
	require.False(t, policy.allowsTool(TerminalToolName))
	require.False(t, policy.allowsTool(SearchToolName))
	require.False(t, policy.allowsTool(BrowserToolName))
	require.True(t, policy.allowsTool(AskUserToolName))
	require.True(t, policy.allowsTool(SubtaskListToolName))

	executor := &flowToolsExecutor{functions: &Functions{Policy: policy}}
	require.NoError(t, ApproveAssessmentCommand(executor, "nmap --top-ports 10 example.test"))
	require.False(t, policy.AssessmentPlanning)
	require.True(t, policy.AssessmentExecution)
	require.True(t, policy.TerminalOnly)
	require.Equal(t, []string{"nmap --top-ports 10 example.test"}, policy.AllowedCommands)
	require.NoError(t, policy.validateCall(TerminalToolName, json.RawMessage(`{"input":"nmap --top-ports 10 example.test","detach":false}`)))
	require.NoError(t, ApproveAssessmentCommand(executor, "httpx -u https://example.test -silent"))
	require.Equal(t, []string{"httpx -u https://example.test -silent"}, policy.AllowedCommands)
}

func TestExplicitDiagnosticCommandLimitsAndAllowlist(t *testing.T) {
	for _, input := range []string{
		"run command whoami\npwd",
		"run command " + strings.Repeat("x", maxDiagnosticCommandLength),
	} {
		command, explicit := ParseExplicitDiagnosticCommand(input)
		require.True(t, explicit, input)
		require.Empty(t, command, input)
		require.Empty(t, InputToolPolicy(input, nil).Policy.AllowedCommands, input)
	}
}

func TestDiagnosticPolicyOverridesUnrestrictedModeAndExecutesOnce(t *testing.T) {
	policy := InputToolPolicy("run comand whoami", nil).Policy
	policy.hostTerminal = true
	policy.commandMode = "unrestricted"

	calls := 0
	executor := &customExecutor{
		policy: policy,
		tclp:   &executorToolCallLog{},
		handlers: map[string]ExecutorHandler{
			TerminalToolName: func(context.Context, string, json.RawMessage) (string, error) {
				calls++
				return "real-user", nil
			},
		},
	}
	args := json.RawMessage(`{"input":"whoami","detach":false}`)
	_, err := executor.Execute(t.Context(), 1, "diagnostic-1", TerminalToolName, TerminalToolName, "", args)
	require.NoError(t, err)

	_, err = executor.Execute(t.Context(), 1, "diagnostic-2", TerminalToolName, TerminalToolName, "", args)
	require.ErrorIs(t, err, ErrToolPolicyBlocked)
	require.Equal(t, 1, calls)

	other := json.RawMessage(`{"input":"hostname","detach":false}`)
	require.ErrorIs(t, policy.validateCall(TerminalToolName, other), ErrToolPolicyBlocked)
}
