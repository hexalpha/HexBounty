package services

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jinzhu/gorm"
)

func (s *HexWorkspaceService) generateAgentFinalReport(agent hexAgentRow, stopReason string) (string, error) {
	run, err := s.loadRun(agent.RunID)
	if err != nil {
		return "", err
	}

	type decision struct {
		Sequence int    `gorm:"column:sequence"`
		State    string `gorm:"column:state"`
		Tool     string `gorm:"column:tool"`
		Reason   string `gorm:"column:reason"`
		Command  string `gorm:"column:command_preview"`
	}
	var decisions []decision
	if err := s.db.Raw(`SELECT sequence, state, tool, reason, command_preview
		FROM hex_workspace_agent_decisions
		WHERE tenant_id = ? AND run_id = ? AND agent_id = ?
		ORDER BY sequence`, s.tenantID, agent.RunID, agent.ID).Scan(&decisions).Error; err != nil {
		return "", err
	}

	type task struct {
		ID       string `gorm:"column:id"`
		Tool     string `gorm:"column:tool"`
		Target   string `gorm:"column:target"`
		Status   string `gorm:"column:status"`
		ExitCode int    `gorm:"column:exit_code"`
	}
	var tasks []task
	if err := s.db.Raw(`SELECT id, tool, target, status, exit_code
		FROM hex_workspace_workflow_tasks WHERE tenant_id = ? AND run_id = ?
		ORDER BY created_at, id`, s.tenantID, agent.RunID).Scan(&tasks).Error; err != nil {
		return "", err
	}

	var evidenceIDs []int64
	if err := s.db.Raw(`SELECT id FROM hex_workspace_workflow_evidence
		WHERE tenant_id = ? AND run_id = ? ORDER BY id`,
		s.tenantID, agent.RunID).Pluck("id", &evidenceIDs).Error; err != nil {
		return "", err
	}
	evidence := make([]string, 0, len(evidenceIDs))
	for _, id := range evidenceIDs {
		evidence = append(evidence, fmt.Sprintf("evidence:%d", id))
	}

	decisionLines := make([]string, 0, len(decisions))
	for _, item := range decisions {
		decisionLines = append(decisionLines, fmt.Sprintf(
			"Decision %d [%s, %s]: %s — %s", item.Sequence, item.State, item.Tool, item.Reason, item.Command))
	}
	taskLines := make([]string, 0, len(tasks))
	for _, item := range tasks {
		taskLines = append(taskLines, fmt.Sprintf(
			"%s %s [%s, exit %d]", item.Tool, item.Target, item.Status, item.ExitCode))
	}
	if len(decisionLines) == 0 {
		decisionLines = append(decisionLines, "No model decisions were persisted.")
	}
	if len(taskLines) == 0 {
		taskLines = append(taskLines, "No tool executions were persisted.")
	}
	if len(evidence) == 0 {
		evidence = []string{}
	}

	report := HexWorkspaceReport{
		RunID:    agent.RunID,
		Title:    "Automated agent assessment",
		Severity: "info",
		Asset:    run.Target,
		Impact:   fmt.Sprintf("Autonomy mode: %s. Authorization confirmed: %t. Allowed scope: %s. Excluded assets: %s.", run.AutonomyMode, run.AuthorizationConfirmed, strings.Join(run.AllowedAssets, ", "), strings.Join(run.ExcludedAssets, ", ")),
		ReproductionSummary: fmt.Sprintf(
			"Stop reason: %s. Agent state: %s. Decisions: %d. Executions: %d. Prompt tokens: %d. Completion tokens: %d. Total tokens: %d.\n\nModel decisions:\n- %s\n\nTool executions:\n- %s\n\nEvidence references: %d. Missing evidence is not treated as a finding.",
			stopReason, agent.State, agent.DecisionCount, agent.ExecutionCount,
			agent.PromptTokens, agent.CompletionTokens, agent.TotalTokens,
			strings.Join(decisionLines, "\n- "), strings.Join(taskLines, "\n- "), len(evidence)),
		Evidence:    evidence,
		Remediation: "No vulnerability is asserted by this automated assessment. Review the persisted evidence and verify any observation before remediation.",
		References:  []string{},
		Status:      hexReportDraft,
		Revision:    1,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
		OwnerID:     agent.UserID,
	}
	report.ID, err = newHexWorkspaceID()
	if err != nil {
		return "", err
	}
	evidenceJSON, err := json.Marshal(report.Evidence)
	if err != nil {
		return "", err
	}
	referencesJSON, err := json.Marshal(report.References)
	if err != nil {
		return "", err
	}

	var reportID string
	err = s.db.Transaction(func(tx *gorm.DB) error {
		insert := tx.Exec(`INSERT INTO hex_workspace_reports
			(id, tenant_id, owner_user_id, created_by_user_id, run_id, title, severity, asset, impact,
			 reproduction_summary, evidence, remediation, reference_urls, status, revision, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT DO NOTHING`,
			report.ID, s.tenantID, report.OwnerID, report.OwnerID, report.RunID, report.Title,
			report.Severity, report.Asset, report.Impact, report.ReproductionSummary,
			string(evidenceJSON), report.Remediation, string(referencesJSON), report.Status,
			report.Revision, report.CreatedAt, report.UpdatedAt)
		if insert.Error != nil {
			return insert.Error
		}
		if err := tx.Raw(`SELECT id FROM hex_workspace_reports
			WHERE tenant_id = ? AND run_id = ? AND title = ? AND deleted_at IS NULL
			LIMIT 1`, s.tenantID, agent.RunID, report.Title).Row().Scan(&reportID); err != nil {
			return err
		}
		if reportID == "" {
			return errors.New("agent report insert did not produce a persisted report")
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("agent report was not persisted: %w", err)
		}
		return "", err
	}
	return reportID, nil
}
