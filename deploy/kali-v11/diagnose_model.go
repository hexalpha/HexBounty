// Bounded local inference diagnostic. It never dispatches a tool or command.
package main

import (
	"context"
	"encoding/json"
	"os"
	"hexbounty/pkg/tools"
	"time"
)

func main() {
	if os.Getenv("HEXB_OLLAMA_VIA_KALI_MCP") != "true" {
		panic("authenticated local MCP required")
	}
	started := time.Now()
	p, err := tools.ProposeAssessmentWithLimits(context.Background(), tools.AssessmentOllamaURL, "Select kali_id to test structured planning only; do not execute a command.", "No command execution is authorized by this test.", "localhost", 120*time.Second, 96, 4096, []string{"kali_id"})
	result := map[string]any{"durationMs": time.Since(started).Milliseconds(), "executionPerformed": false, "outputTokens": p.OutputTokens, "totalTokens": p.TotalTokens}
	if err != nil {
		result["error"] = err.Error()
	} else {
		result["selectedTool"] = p.Tool
	}
	json.NewEncoder(os.Stdout).Encode(result)
}
