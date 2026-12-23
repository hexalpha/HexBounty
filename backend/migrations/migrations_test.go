package migrations

import (
	"strings"
	"testing"
)

// goose keys a migration on the digits before the first underscore; a clash panics the server at startup.
func TestMigrations_EmbedMigrations_VersionsAreUniqueAcrossFileNames(t *testing.T) {
	entries, err := EmbedMigrations.ReadDir("sql")
	if err != nil {
		t.Fatalf("read sql dir: %v", err)
	}

	seen := make(map[string]string, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		version, _, found := strings.Cut(name, "_")
		if !found {
			t.Errorf("%s has no version prefix", name)
			continue
		}
		if previous, clash := seen[version]; clash {
			t.Errorf("%s and %s share goose version %s", previous, name, version)
			continue
		}
		seen[version] = name
	}

	if len(seen) == 0 {
		t.Fatal("no migrations found, so this proves nothing")
	}
}

func TestMigrations_HexWorkspaceReportsDefineTenantScopedLifecycle(t *testing.T) {
	source, err := EmbedMigrations.ReadFile("sql/20261024_120000_hexbounty_reports.sql")
	if err != nil {
		t.Fatalf("read report migration: %v", err)
	}

	sql := string(source)
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS hex_workspace_reports",
		"FOREIGN KEY (tenant_id, run_id)",
		"hex_workspace_report_idempotency",
		"hex_workspace_report_audit_events",
		"hex_workspace_report_events",
		"hex_workspace_reports_owner_idx",
		"hex_workspace_reports_run_idx",
		"hex.reports.admin",
		"DELETE FROM privileges WHERE name LIKE 'hex.reports.%'",
	} {
		if !strings.Contains(sql, required) {
			t.Errorf("report migration is missing %q", required)
		}
	}

}

func TestMigrations_ChatGenerationMetricsAreAdditive(t *testing.T) {
	source, err := EmbedMigrations.ReadFile("sql/20261123_001000_hexbounty_chat_generation_metrics.sql")
	if err != nil {
		t.Fatalf("read chat metrics migration: %v", err)
	}
	sql := string(source)
	for _, required := range []string{"ADD COLUMN IF NOT EXISTS prompt_tokens", "ADD COLUMN IF NOT EXISTS output_tokens", "DEFAULT 0", "DROP COLUMN IF EXISTS output_tokens", "DROP COLUMN IF EXISTS prompt_tokens"} {
		if !strings.Contains(sql, required) {
			t.Errorf("chat metrics migration is missing %q", required)
		}
	}
}

func TestMigrations_ChatGenerationDurationIsAdditive(t *testing.T) {
	source, err := EmbedMigrations.ReadFile("sql/20261124_001000_hexbounty_chat_generation_duration.sql")
	if err != nil {
		t.Fatalf("read chat duration migration: %v", err)
	}
	sql := string(source)
	for _, required := range []string{"ADD COLUMN IF NOT EXISTS generation_nanos", "DEFAULT 0", "DROP COLUMN IF EXISTS generation_nanos"} {
		if !strings.Contains(sql, required) {
			t.Errorf("chat duration migration is missing %q", required)
		}
	}
}

func TestMigrations_ChatInferencePhasesAreAdditive(t *testing.T) {
	source, err := EmbedMigrations.ReadFile("sql/20261125_001000_hexbounty_chat_inference_phases.sql")
	if err != nil {
		t.Fatalf("read inference phases migration: %v", err)
	}
	sql := string(source)
	for _, required := range []string{"ADD COLUMN IF NOT EXISTS model_load_nanos", "ADD COLUMN IF NOT EXISTS prompt_eval_nanos", "DROP COLUMN IF EXISTS prompt_eval_nanos"} {
		if !strings.Contains(sql, required) {
			t.Errorf("inference phases migration is missing %q", required)
		}
	}
}

func TestMigrations_HexBountyAgentReasoningPersistsEvidenceAndBudgets(t *testing.T) {
	source, err := EmbedMigrations.ReadFile("sql/20261115_001000_hexbounty_agent_reasoning.sql")
	if err != nil {
		t.Fatalf("read agent reasoning migration: %v", err)
	}
	sql := string(source)
	for _, required := range []string{
		"max_total_tokens",
		"allowed_tools",
		"remaining_question",
		"completion_token_limit",
		"model_context",
		"model_response",
		"hex_workspace_agents_total_budget_valid",
	} {
		if !strings.Contains(sql, required) {
			t.Errorf("agent reasoning migration is missing %q", required)
		}
	}
}

func TestMigrations_HexBountyExecutionRecoveryPersistsIdentityAndUncertainState(t *testing.T) {
	source, err := EmbedMigrations.ReadFile("sql/20261116_001000_hexbounty_execution_recovery.sql")
	if err != nil {
		t.Fatalf("read execution recovery migration: %v", err)
	}
	sql := string(source)
	for _, required := range []string{
		"execution_id",
		"idempotency_key",
		"hex_workspace_workflow_execution_id_idx",
		"hex_workspace_workflow_idempotency_idx",
		"needs_review",
	} {
		if !strings.Contains(sql, required) {
			t.Errorf("execution recovery migration is missing %q", required)
		}
	}
}
