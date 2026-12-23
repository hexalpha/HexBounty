package providers

import (
	"fmt"
	"github.com/vxcontrol/langchaingo/llms"
	"hexbounty/pkg/tools"
	"strings"
)

func (fp *flowProvider) constrainTerminalChain(chain []llms.MessageContent) []llms.MessageContent {
	policy := tools.ExecutorPolicy(fp.executor)
	if policy == nil || (!policy.TerminalOnly && !policy.AssessmentPlanning) {
		return chain
	}
	if policy.AssessmentPlanning {
		prompt := "You are preparing an authorized security assessment plan only. Do not call terminal, browser, search, network, file, code, pentester, or delegated-agent tools. Do not contact the target, inspect DNS, install anything, or execute commands. Create visible phased subtasks in the requested order, list exact proposed commands with purpose, target, expected effect, limits, and evidence path, and identify tool/version checks as pending. Then use the ask tool to request explicit approval for the next individual command. The authorization checkbox is not command approval. Report only planned or operator-supplied facts; never fabricate results."
		result := append([]llms.MessageContent(nil), chain...)
		for i := range result {
			if result[i].Role == llms.ChatMessageTypeSystem {
				result[i] = llms.TextParts(llms.ChatMessageTypeSystem, prompt)
				return result
			}
		}
		return append([]llms.MessageContent{llms.TextParts(llms.ChatMessageTypeSystem, prompt)}, result...)
	}
	// The ordinary orchestrator prompt asks for research and delegation. Those
	// capabilities are absent in this explicitly constrained execution mode.
	prompt := fmt.Sprintf("You execute an operator-approved local terminal verification. The terminal is the real persistent Kali host session. Working directory: %s. Use structured terminal tool calls with detach=false and timeout=30. Execute ONLY the commands below, once each, in order. Never use search, browser navigation, research, delegation, file editing, package installation, or any extra endpoint. Only these HTTP origins are authorized: %s. After execution, use done if available; otherwise finish with a concise final response containing command, actual HTTP status, relevant headers and evidence. Never fabricate results.\nApproved commands:\n%s", fp.cfg.HostSSHStartDir, strings.Join(policy.AllowedOrigins, ", "), strings.Join(policy.AllowedCommands, "\n"))
	if policy.DiagnosticOnly {
		prompt = fmt.Sprintf("Run the single allowlisted read-only diagnostic command in the real persistent host terminal at most once. Do not plan, research, search, browse, delegate, create subtasks, or generate another command. Use the terminal tool once with detach=false and timeout=30, then stop and report only the exact command, actual output and exit code. Include a duration only if the runtime returned one. If no approved command is listed, do not call the terminal; report that the requested command is not in the diagnostic allowlist. Never fabricate output.\nApproved command:\n%s", strings.Join(policy.AllowedCommands, "\n"))
	} else if policy.TerminalCommandPolicy() == "unrestricted" {
		prompt = fmt.Sprintf("The authenticated operator has explicitly enabled unrestricted commands in the real persistent Kali host terminal. Working directory: %s. Generate normal shell commands and pipelines to fulfill the operator's request; no exact-command allowlist applies. This is command authority, not permission to expand the requested task or target scope. Use structured terminal tool calls, detach=false and timeout=30. Search, browser, web research and delegated agents are disabled. Do not install packages, modify files, or add tasks unless requested by the operator. Stop when the requested checks finish; use done if available and report only actual evidence. Never fabricate results.", fp.cfg.HostSSHStartDir)
	}
	result := append([]llms.MessageContent(nil), chain...)
	for i := range result {
		if result[i].Role == llms.ChatMessageTypeSystem {
			result[i] = llms.TextParts(llms.ChatMessageTypeSystem, prompt)
			return result
		}
	}
	return append([]llms.MessageContent{llms.TextParts(llms.ChatMessageTypeSystem, prompt)}, result...)
}
