package services

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"hexbounty/pkg/server/response"
	"hexbounty/pkg/tools"

	"github.com/gin-gonic/gin"
	"github.com/jinzhu/gorm"
	"github.com/sirupsen/logrus"
)

type assessmentFinding struct {
	ID                 string    `json:"id"`
	WorkspaceID        string    `json:"workspaceId"`
	RunID              string    `json:"runId"`
	Target             string    `json:"target"`
	Tool               string    `json:"tool"`
	DetectionType      string    `json:"detectionType"`
	Severity           string    `json:"severity"`
	EvidenceID         int64     `json:"evidenceId"`
	ReproductionNotes  string    `json:"reproductionNotes"`
	VerificationStatus string    `json:"verificationStatus"`
	Remediation        string    `json:"remediation"`
	CreatedAt          time.Time `json:"createdAt"`
}

type assessmentJob struct {
	ID        string    `json:"id"`
	RunID     string    `json:"runId"`
	Status    string    `json:"status"`
	ReportID  string    `json:"reportId,omitempty"`
	Error     string    `json:"error,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type assessmentRequest struct {
	Scheme string `json:"scheme,omitempty"`
	Port   int    `json:"port,omitempty"`
	Target string `json:"target,omitempty"`
}

func (s *HexWorkspaceService) CreateAssessment(c *gin.Context) {
	var req assessmentRequest
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&req); err != nil {
			response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
			return
		}
	}
	if req.Port < 0 || req.Port > 65535 {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, fmt.Errorf("port must be between 1 and 65535"))
		return
	}
	run, ok := s.findRun(c)
	if !ok {
		return
	}
	uid := c.GetUint64("uid")
	if !run.AuthorizationConfirmed {
		response.Error(c, response.ErrNotPermitted, fmt.Errorf("explicit authorization confirmation is required"))
		return
	}
	scheme := strings.ToLower(strings.TrimSpace(req.Scheme))
	if scheme == "" {
		scheme = "https"
	}
	ports := []int(nil)
	if req.Port > 0 {
		ports = []int{req.Port}
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		target = run.Target
	}
	if strings.HasPrefix(strings.ToLower(target), "http://") && req.Scheme == "" {
		scheme = "http"
	}
	target = strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
	target = strings.TrimSuffix(target, "/")
	proposals := []tools.AssessmentTaskProposal{
		{Tool: "httpx", Target: target, Scheme: scheme, Ports: ports},
		{Tool: "whatweb", Target: target, Scheme: scheme, Ports: ports},
		{Tool: "nuclei", Target: target, Scheme: scheme, Ports: ports},
	}
	type queuedTask struct {
		id       string
		proposal tools.AssessmentTaskProposal
		toolName string
		depends  string
	}
	queued := make([]queuedTask, 0, len(proposals))
	ids := make([]string, 0, len(proposals))
	for _, proposal := range proposals {
		preview, err := tools.BuildAssessmentCommandPreview(proposal, run.AllowedAssets, run.ExcludedAssets)
		if err != nil {
			response.Error(c, response.ErrHexWorkspaceScopeRejected, err)
			return
		}
		if preview.RequiresApproval {
			approved, err := s.hasCommandApproval(run.ID, uid, preview.Fingerprint)
			if err != nil {
				response.Error(c, response.ErrInternal, err)
				return
			}
			if !approved {
				response.Error(c, response.ErrNotPermitted, fmt.Errorf("exact command approval is required for workflow tool %q", preview.Tool))
				return
			}
		}
		dep := ""
		if len(ids) > 0 {
			dep = ids[len(ids)-1]
		}
		id, err := newHexWorkspaceID()
		if err != nil {
			response.Error(c, response.ErrInternal, err)
			return
		}
		queued = append(queued, queuedTask{id: id, proposal: proposal, toolName: preview.Tool, depends: dep})
		ids = append(ids, id)
	}
	jobID, err := newHexWorkspaceID()
	if err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	taskIDsJSON, err := json.Marshal(ids)
	if err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	if err := s.db.Transaction(func(tx *gorm.DB) error {
		for _, task := range queued {
			portsJSON, err := json.Marshal(task.proposal.Ports)
			if err != nil {
				return err
			}
			if err := tx.Exec(`INSERT INTO hex_workspace_workflow_tasks
				(id, execution_id, idempotency_key, tenant_id, run_id, user_id, tool, target, ports, path, scheme, depends_on, max_attempts)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				task.id, task.id, "assessment:"+task.id, s.tenantID, run.ID, uid, task.toolName, target,
				string(portsJSON), "", scheme, task.depends, 2).Error; err != nil {
				return err
			}
		}
		return tx.Exec(`INSERT INTO hex_workspace_assessment_jobs
			(id, tenant_id, run_id, owner_user_id, task_ids) VALUES (?, ?, ?, ?, ?)`,
			jobID, s.tenantID, run.ID, uid, string(taskIDsJSON)).Error
	}); err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	for _, id := range ids {
		go s.runWorkflowTask(id)
	}
	go s.completeAssessmentWhenReady(jobID, run.ID, uid, ids)
	response.Success(c, http.StatusAccepted, gin.H{"jobId": jobID, "taskIds": ids})
}

func (s *HexWorkspaceService) completeAssessmentWhenReady(jobID, runID string, uid uint64, taskIDs []string) {
	const timeout = 7 * time.Minute
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	claim := s.db.Exec(`UPDATE hex_workspace_assessment_jobs SET status='running', updated_at=NOW()
		WHERE tenant_id=? AND id=? AND status='queued'`, s.tenantID, jobID)
	if claim.Error != nil {
		s.failAssessment(jobID, claim.Error.Error())
		return
	}
	if claim.RowsAffected == 0 {
		return
	}
	for {
		var rows []struct {
			ID     string `gorm:"column:id"`
			Status string `gorm:"column:status"`
		}
		if err := s.db.Raw(`SELECT id, status FROM hex_workspace_workflow_tasks
			WHERE tenant_id=? AND run_id=? AND id IN (?) ORDER BY created_at`,
			s.tenantID, runID, taskIDs).Scan(&rows).Error; err != nil {
			s.failAssessment(jobID, err.Error())
			return
		}
		if len(rows) != len(taskIDs) {
			s.failAssessment(jobID, "assessment task records are incomplete")
			return
		}
		complete := true
		for _, row := range rows {
			if row.Status != "complete" {
				if row.Status == "failed" || row.Status == "cancelled" || row.Status == "needs_review" {
					s.failAssessment(jobID, "assessment task "+row.ID+" "+row.Status)
					return
				}
				complete = false
			}
		}
		if complete {
			if _, err := s.generateAssessmentReport(jobID, runID, uid, taskIDs); err != nil {
				s.failAssessment(jobID, err.Error())
			}
			return
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			s.failAssessment(jobID, "assessment exceeded its completion timeout")
			return
		}
	}
}

func (s *HexWorkspaceService) failAssessment(jobID, message string) {
	if err := s.db.Exec(`UPDATE hex_workspace_assessment_jobs SET status='failed', error=?, updated_at=NOW()
		WHERE tenant_id=? AND id=? AND status IN ('queued', 'running')`,
		message, s.tenantID, jobID).Error; err != nil {
		logrus.WithError(err).WithField("job_id", jobID).Error("failed to persist HexBounty assessment failure")
	}
}

func (s *HexWorkspaceService) generateAssessmentReport(jobID, runID string, uid uint64, taskIDs []string) (string, error) {
	var reportID string
	err := s.db.Transaction(func(tx *gorm.DB) error {
		var err error
		reportID, err = s.generateAssessmentReportInTx(tx, runID, uid, taskIDs)
		if err != nil {
			return err
		}
		update := tx.Exec(`UPDATE hex_workspace_assessment_jobs SET status='complete', report_id=?, updated_at=NOW()
			WHERE tenant_id=? AND id=? AND status='running'`, reportID, s.tenantID, jobID)
		if update.Error != nil {
			return update.Error
		}
		if update.RowsAffected != 1 {
			return fmt.Errorf("assessment job %q lost its completion claim", jobID)
		}
		return nil
	})
	return reportID, err
}

func (s *HexWorkspaceService) generateAssessmentReportInTx(tx *gorm.DB, runID string, uid uint64, taskIDs []string) (string, error) {
	var evidence []struct {
		ID     int64  `gorm:"column:id"`
		Tool   string `gorm:"column:tool"`
		Target string `gorm:"column:target"`
		Data   []byte `gorm:"column:data"`
	}
	if err := tx.Raw(`SELECT id, tool, target, data FROM hex_workspace_workflow_evidence
		WHERE tenant_id=? AND run_id=? AND task_id IN (?) ORDER BY created_at`, s.tenantID, runID, taskIDs).Scan(&evidence).Error; err != nil {
		return "", err
	}
	if len(evidence) == 0 {
		return "", fmt.Errorf("assessment completed without structured evidence")
	}
	evidenceRefs := make([]string, 0, len(evidence))
	for _, item := range evidence {
		evidenceRefs = append(evidenceRefs, fmt.Sprintf("evidence:%d", item.ID))
		detection := "informational-observation"
		notes := "Observed by the tool; this is not a confirmed vulnerability."
		if item.Tool == "nuclei" {
			detection = "informational-template-match"
			notes = "Nuclei matched the bundled informational health template; no vulnerability is asserted."
		}
		findingID, err := newHexWorkspaceID()
		if err != nil {
			return "", err
		}
		if err := tx.Exec(`INSERT INTO hex_workspace_findings
			(id, tenant_id, workspace_id, run_id, target, tool, detection_type, severity, evidence_id,
			reproduction_notes, verification_status, remediation)
			VALUES (?, ?, ?, ?, ?, ?, ?, 'info', ?, ?, 'observed', ?)`,
			findingID, s.tenantID, runID, runID, item.Target, item.Tool, detection, item.ID, notes,
			"Review the raw evidence and verify scope before treating this observation as a finding.").Error; err != nil {
			return "", err
		}
	}
	reportID, err := newHexWorkspaceID()
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	title := "Automated local web assessment"
	summary := "HTTPx discovery, WhatWeb fingerprinting, and Nuclei informational checks completed with persisted evidence."
	remediation := "No vulnerability was confirmed. Validate informational observations manually before remediation."
	evidenceJSON, err := json.Marshal(evidenceRefs)
	if err != nil {
		return "", err
	}
	referencesJSON, err := json.Marshal([]string{})
	if err != nil {
		return "", err
	}
	if err := tx.Exec(`INSERT INTO hex_workspace_reports
		(id, tenant_id, owner_user_id, created_by_user_id, run_id, title, severity, asset, impact,
		reproduction_summary, evidence, remediation, reference_urls, status, revision, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', 1, ?, ?)`,
		reportID, s.tenantID, uid, uid, runID, title, "info", runID, "Informational observations only.",
		summary, string(evidenceJSON), remediation, string(referencesJSON), now, now).Error; err != nil {
		return "", err
	}
	return reportID, nil
}

func (s *HexWorkspaceService) ListFindings(c *gin.Context) {
	run, ok := s.findRun(c)
	if !ok {
		return
	}
	var rows []assessmentFinding
	if err := s.db.Raw(`SELECT id, workspace_id, run_id, target, tool, detection_type, severity,
		evidence_id, reproduction_notes, verification_status, remediation, created_at
		FROM hex_workspace_findings WHERE tenant_id=? AND run_id=? ORDER BY created_at`,
		s.tenantID, run.ID).Scan(&rows).Error; err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	response.Success(c, http.StatusOK, gin.H{"findings": rows})
}

func (s *HexWorkspaceService) ExportReport(c *gin.Context) {
	if !s.requireReportPrivilege(c, "hex.reports.view") {
		return
	}
	report, ok := s.findReport(c, hasReportPrivilege(c, "hex.reports.admin"))
	if !ok {
		return
	}
	format := c.Param("format")
	var body string
	contentType := "application/json"
	switch format {
	case "pdf":
		ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
		defer cancel()
		raw, err := tools.ConversationDocument(ctx, "report", s.workReportPDFPayload(report))
		if err != nil {
			c.JSON(503, gin.H{"error": "PDF renderer unavailable. Original report and other exports remain available."})
			return
		}
		var rendered struct {
			PDF string `json:"pdf"`
		}
		if json.Unmarshal(raw, &rendered) != nil {
			response.Error(c, response.ErrInternal, nil)
			return
		}
		pdf, err := base64.StdEncoding.DecodeString(rendered.PDF)
		if err != nil || !bytes.HasPrefix(pdf, []byte("%PDF-")) {
			response.Error(c, response.ErrInternal, nil)
			return
		}
		c.Header("Content-Disposition", "attachment; filename=hexbounty-report-"+report.ID+".pdf")
		c.Data(200, "application/pdf", pdf)
		return
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			response.Error(c, response.ErrInternal, err)
			return
		}
		body = string(data)
	case "markdown":
		contentType = "text/markdown; charset=utf-8"
		body = fmt.Sprintf("# %s\n\n- Severity: %s\n- Asset: %s\n\n## Summary\n%s\n\n## Evidence\n%s\n\n## Remediation\n%s\n",
			report.Title, report.Severity, report.Asset, report.ReproductionSummary, strings.Join(report.Evidence, "\n"), report.Remediation)
	case "html":
		contentType = "text/html; charset=utf-8"
		var err error
		body, err = renderReportHTML(report)
		if err != nil {
			response.Error(c, response.ErrInternal, err)
			return
		}
	default:
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
		return
	}
	c.Data(http.StatusOK, contentType, []byte(body))
}

func renderReportHTML(report HexWorkspaceReport) (string, error) {
	const source = `<!doctype html><html><body><h1>{{.Title}}</h1><p>Severity: {{.Severity}}</p><p>{{.ReproductionSummary}}</p><h2>Evidence</h2><pre>{{range .Evidence}}{{.}}{{"\n"}}{{end}}</pre><h2>Remediation</h2><p>{{.Remediation}}</p></body></html>`
	tmpl, err := template.New("report").Parse(source)
	if err != nil {
		return "", err
	}
	var body strings.Builder
	if err := tmpl.Execute(&body, report); err != nil {
		return "", err
	}
	return body.String(), nil
}
