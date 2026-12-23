package services

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"hexbounty/pkg/server/logger"
	"hexbounty/pkg/server/response"
	"hexbounty/pkg/tools"

	"github.com/gin-gonic/gin"
	"github.com/jinzhu/gorm"
)

const (
	hexWorkspaceReadOnly = "read-only"
	hexWorkspaceQueued   = "queued"
	hexWorkspaceIntake   = "intake"
	hexAutonomyManual    = "MANUAL"
	hexAutonomySemi      = "SEMI_AUTOMATIC"
	hexAutonomyFull      = "FULLY_AUTOMATIC"
)

type HexWorkspaceService struct {
	db       *gorm.DB
	tenantID string

	chatModelsFn        func(context.Context) ([]tools.ConversationModel, error)
	chatStreamFn        func(context.Context, tools.ConversationRequest, func(tools.ConversationChunk) error) error
	chatMu              sync.Mutex
	chatCancels         map[string]context.CancelFunc
	mu                  sync.RWMutex
	subscribers         map[string]map[chan HexWorkspaceEvent]struct{}
	resourceSubscribers map[chan HexWorkspaceResourceEvent]struct{}
	executions          map[string]context.CancelFunc
	workflowMu          sync.Mutex
	workflowCancels     map[string]context.CancelFunc
	workflowExecutor    func(context.Context, []string) tools.AssessmentExecutionResult
}

type HexWorkspaceRun struct {
	ID                     string    `json:"id"`
	Program                string    `json:"program"`
	Target                 string    `json:"target"`
	AllowedAssets          []string  `json:"allowedAssets"`
	ExcludedAssets         []string  `json:"excludedAssets"`
	Notes                  string    `json:"notes"`
	Mode                   string    `json:"mode"`
	AutonomyMode           string    `json:"autonomyMode"`
	AuthorizationConfirmed bool      `json:"authorizationConfirmed"`
	Status                 string    `json:"status"`
	CurrentPhase           string    `json:"currentPhase"`
	CreatedAt              time.Time `json:"createdAt"`
	UpdatedAt              time.Time `json:"updatedAt"`
}

type HexWorkspaceEvent struct {
	Sequence  int64           `json:"sequence"`
	RunID     string          `json:"runId"`
	EventType string          `json:"eventType"`
	Phase     string          `json:"phase"`
	Severity  string          `json:"severity"`
	Message   string          `json:"message"`
	Stdout    string          `json:"stdout,omitempty"`
	Stderr    string          `json:"stderr,omitempty"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt time.Time       `json:"createdAt"`
}

type hexWorkspaceRunRow struct {
	ID                     string    `gorm:"column:id"`
	Program                string    `gorm:"column:program"`
	Target                 string    `gorm:"column:target"`
	AllowedAssets          []byte    `gorm:"column:allowed_assets"`
	ExcludedAssets         []byte    `gorm:"column:excluded_assets"`
	Notes                  string    `gorm:"column:notes"`
	Mode                   string    `gorm:"column:mode"`
	AutonomyMode           string    `gorm:"column:autonomy_mode"`
	AuthorizationConfirmed bool      `gorm:"column:authorization_confirmed"`
	Status                 string    `gorm:"column:status"`
	CurrentPhase           string    `gorm:"column:current_phase"`
	CreatedAt              time.Time `gorm:"column:created_at"`
	UpdatedAt              time.Time `gorm:"column:updated_at"`
}

type hexWorkspaceEventRow struct {
	Sequence  int64     `gorm:"column:sequence"`
	RunID     string    `gorm:"column:run_id"`
	EventType string    `gorm:"column:event_type"`
	Phase     string    `gorm:"column:phase"`
	Severity  string    `gorm:"column:severity"`
	Message   string    `gorm:"column:message"`
	Stdout    string    `gorm:"column:stdout"`
	Stderr    string    `gorm:"column:stderr"`
	Payload   []byte    `gorm:"column:payload"`
	CreatedAt time.Time `gorm:"column:created_at"`
}

type hexCreateRunRequest struct {
	Work                   *hexWorkSettings `json:"work,omitempty"`
	Program                string           `json:"program" binding:"required,max=200"`
	Target                 string           `json:"target" binding:"required,max=500"`
	AllowedAssets          []string         `json:"allowedAssets"`
	ExcludedAssets         []string         `json:"excludedAssets"`
	Notes                  string           `json:"notes"`
	Mode                   string           `json:"mode"`
	AutonomyMode           string           `json:"autonomyMode"`
	AuthorizationConfirmed bool             `json:"authorizationConfirmed"`
}

type hexApprovalRequest struct {
	Action             string `json:"action" binding:"required,max=100"`
	CommandFingerprint string `json:"commandFingerprint" binding:"required,len=64"`
	Tool               string `json:"tool" binding:"required,max=32"`
	Target             string `json:"target" binding:"required,max=500"`
	Ports              []int  `json:"ports,omitempty"`
	Path               string `json:"path,omitempty"`
	Scheme             string `json:"scheme,omitempty"`
}

type hexExecutionRequest struct {
	Tool   string `json:"tool" binding:"required,max=32"`
	Target string `json:"target" binding:"required,max=500"`
	Ports  []int  `json:"ports,omitempty"`
	Path   string `json:"path,omitempty"`
	Scheme string `json:"scheme,omitempty"`
}

func NewHexWorkspaceService(db *gorm.DB, tenantID string) *HexWorkspaceService {
	service := &HexWorkspaceService{
		db:                  db,
		chatCancels:         make(map[string]context.CancelFunc),
		chatModelsFn:        tools.DiscoverConversationModels,
		chatStreamFn:        tools.StreamConversation,
		tenantID:            tenantID,
		subscribers:         make(map[string]map[chan HexWorkspaceEvent]struct{}),
		resourceSubscribers: make(map[chan HexWorkspaceResourceEvent]struct{}),
		executions:          make(map[string]context.CancelFunc),
		workflowCancels:     make(map[string]context.CancelFunc),
	}
	return service
}

// RecoverWorkflowTasks resumes durable tasks after migrations and services are ready.
func (s *HexWorkspaceService) RecoverWorkflowTasks() {
	if s.db != nil {
		go s.recoverWorkflowTasks()
	}
}

func (s *HexWorkspaceService) ListRuns(c *gin.Context) {
	uid := c.GetUint64("uid")
	var rows []hexWorkspaceRunRow
	if err := s.db.Raw(`
		SELECT id, program, target, allowed_assets, excluded_assets, notes, mode, autonomy_mode,
		       authorization_confirmed,
		       status, current_phase, created_at, updated_at
		FROM hex_workspace_runs
		WHERE tenant_id = ? AND user_id = ?
		ORDER BY created_at DESC`, s.tenantID, uid).Scan(&rows).Error; err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}

	runs := make([]HexWorkspaceRun, 0, len(rows))
	for _, row := range rows {
		run, err := decodeHexWorkspaceRun(row)
		if err != nil {
			response.Error(c, response.ErrInternal, err)
			return
		}
		s.applyAutonomyMode(&run)
		runs = append(runs, run)
	}
	response.Success(c, http.StatusOK, gin.H{"runs": runs})
}

func (s *HexWorkspaceService) CreateRun(c *gin.Context) {
	var req hexCreateRunRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	if err := validateWorkSettings(req.Work, req.Target); err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	req.Program = strings.TrimSpace(req.Program)
	req.Target = strings.TrimSpace(req.Target)
	if req.Mode != "" && req.Mode != hexWorkspaceReadOnly {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, fmt.Errorf("only read-only mode is available"))
		return
	}
	req.AutonomyMode = strings.ToUpper(strings.TrimSpace(req.AutonomyMode))
	if req.AutonomyMode == "" {
		req.AutonomyMode = hexAutonomyManual
	}
	if req.AutonomyMode != hexAutonomyManual && req.AutonomyMode != hexAutonomySemi && req.AutonomyMode != hexAutonomyFull {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, fmt.Errorf("unsupported autonomy mode"))
		return
	}
	if req.Target == "" || len(req.AllowedAssets) == 0 {
		response.Error(c, response.ErrHexWorkspaceScopeRejected, fmt.Errorf("target and at least one allowed asset are required"))
		return
	}
	if !req.AuthorizationConfirmed {
		response.Error(c, response.ErrHexWorkspaceScopeRejected, fmt.Errorf("explicit authorization confirmation is required"))
		return
	}
	if len(req.AllowedAssets) > 64 || len(req.ExcludedAssets) > 64 {
		response.Error(c, response.ErrHexWorkspaceScopeRejected, fmt.Errorf("scope supports at most 64 in-scope and 64 excluded assets"))
		return
	}
	for _, asset := range append(append([]string{}, req.AllowedAssets...), req.ExcludedAssets...) {
		if err := validateHexAsset(asset); err != nil {
			response.Error(c, response.ErrHexWorkspaceScopeRejected, err)
			return
		}
	}
	if !hexScopeContains(req.Target, req.AllowedAssets) {
		response.Error(c, response.ErrHexWorkspaceScopeRejected, fmt.Errorf("target is not covered by allowed assets"))
		return
	}
	if hexScopeContains(req.Target, req.ExcludedAssets) {
		response.Error(c, response.ErrHexWorkspaceScopeRejected, fmt.Errorf("target matches an excluded asset"))
		return
	}

	uid := c.GetUint64("uid")
	idempotencyKey := strings.TrimSpace(c.GetHeader("Idempotency-Key"))
	if idempotencyKey != "" {
		var existing hexWorkspaceRunRow
		query := s.db.Raw(`SELECT id, program, target, allowed_assets, excluded_assets, notes, mode, autonomy_mode,
			authorization_confirmed,
			status, current_phase, created_at, updated_at
			FROM hex_workspace_runs WHERE tenant_id = ? AND user_id = ? AND idempotency_key = ?`,
			s.tenantID, uid, idempotencyKey).Scan(&existing)
		if query.Error == nil && existing.ID != "" {
			run, err := decodeHexWorkspaceRun(existing)
			if err != nil {
				response.Error(c, response.ErrInternal, err)
				return
			}
			s.applyAutonomyMode(&run)
			response.Success(c, http.StatusOK, run)
			return
		}
	}

	runID, err := newHexWorkspaceID()
	if err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	allowed, _ := json.Marshal(req.AllowedAssets)
	excluded, _ := json.Marshal(req.ExcludedAssets)
	mode := hexWorkspaceReadOnly
	if err := s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(`
		INSERT INTO hex_workspace_runs
		(id, tenant_id, user_id, program, target, allowed_assets, excluded_assets, notes,
		 mode, autonomy_mode, authorization_confirmed, status, current_phase, idempotency_key)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			runID, s.tenantID, uid, req.Program, req.Target, string(allowed), string(excluded),
			req.Notes, mode, req.AutonomyMode, req.AuthorizationConfirmed, hexWorkspaceQueued, hexWorkspaceIntake, idempotencyKey).Error; err != nil {
			return err
		}
		if req.Work != nil {
			w := req.Work
			return tx.Exec(`INSERT INTO hex_work_settings(tenant_id,user_id,run_id,target_type,intensity,objective,isolated_lab)VALUES(?,?,?,?,?,?,?)`, s.tenantID, uid, runID, w.TargetType, w.Intensity, w.Objective, w.IsolatedLab).Error
		}
		return nil
	}); err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}

	event := s.recordEvent(uid, runID, HexWorkspaceEvent{
		EventType: "audit",
		Phase:     hexWorkspaceIntake,
		Severity:  "INFO",
		Message:   "Scoped read-only assessment intake created.",
		Payload:   json.RawMessage(`{"action":"run.created","mode":"read-only"}`),
	})
	if event.Sequence == 0 {
		logger.FromContext(c).Warn("HexBounty run created without an intake event")
	}

	run := HexWorkspaceRun{
		ID: runID, Program: req.Program, Target: req.Target,
		AllowedAssets: req.AllowedAssets, ExcludedAssets: req.ExcludedAssets,
		Notes: req.Notes, Mode: mode, AutonomyMode: req.AutonomyMode,
		AuthorizationConfirmed: req.AuthorizationConfirmed, Status: hexWorkspaceQueued,
		CurrentPhase: hexWorkspaceIntake, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	response.Success(c, http.StatusCreated, run)
}

func (s *HexWorkspaceService) GetRun(c *gin.Context) {
	run, ok := s.findRun(c)
	if !ok {
		return
	}
	response.Success(c, http.StatusOK, run)
}

// DeleteRun removes a run owned by the caller, or any run in the configured
// tenant when the caller has the established flows.admin privilege. The
// deletion audit is stored separately because the run's event rows are
// intentionally removed by the run's ON DELETE CASCADE constraint.
func (s *HexWorkspaceService) DeleteRun(c *gin.Context) {
	uid := c.GetUint64("uid")
	privs := c.GetStringSlice("prm")
	isAdmin := slices.Contains(privs, "flows.admin")
	if !isAdmin && !slices.Contains(privs, "flows.delete") {
		response.Error(c, response.ErrNotPermitted, nil)
		return
	}

	runID := c.Param("runID")
	var run hexWorkspaceRunRow
	query := s.db.Raw(`SELECT id FROM hex_workspace_runs
		WHERE tenant_id = ? AND id = ? AND (user_id = ? OR ?)`,
		s.tenantID, runID, uid, isAdmin).Scan(&run)
	if query.Error != nil && !gorm.IsRecordNotFoundError(query.Error) {
		response.Error(c, response.ErrInternal, query.Error)
		return
	}
	if run.ID == "" {
		response.Error(c, response.ErrHexWorkspaceNotFound, gorm.ErrRecordNotFound)
		return
	}

	auditPayload := json.RawMessage(`{"action":"run.deleted","execution":"not_started"}`)
	tx := s.db.Begin()
	if tx.Error != nil {
		response.Error(c, response.ErrInternal, tx.Error)
		return
	}
	auditRow := tx.Raw(`INSERT INTO hex_workspace_audit_events
		(tenant_id, run_id, user_id, event_type, phase, severity, message, payload)
		VALUES (?, ?, ?, 'audit', 'archive', 'INFO', ?, ?)
		RETURNING id`, s.tenantID, runID, uid,
		"Scoped read-only assessment run deleted.", string(auditPayload)).Row()
	var auditSequence int64
	if err := auditRow.Scan(&auditSequence); err != nil {
		tx.Rollback()
		response.Error(c, response.ErrInternal, err)
		return
	}
	if err := tx.Exec(`DELETE FROM hex_workspace_runs
		WHERE tenant_id = ? AND id = ?`, s.tenantID, runID).Error; err != nil {
		tx.Rollback()
		response.Error(c, response.ErrInternal, err)
		return
	}
	if err := tx.Commit().Error; err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}

	// The persisted audit row survives the run's cascade. Active SSE clients
	// receive the same deletion signal before their stream is cleaned up.
	s.publish(HexWorkspaceEvent{
		Sequence: auditSequence, RunID: runID, EventType: "audit", Phase: "archive", Severity: "INFO",
		Message: "Scoped read-only assessment run deleted.", Payload: auditPayload,
	})
	response.Success(c, http.StatusOK, gin.H{"deleted": true, "runId": runID})
}

func (s *HexWorkspaceService) ListEvents(c *gin.Context) {
	runID := c.Param("runID")
	if _, ok := s.findRun(c); !ok {
		return
	}
	var rows []hexWorkspaceEventRow
	if err := s.db.Raw(`SELECT sequence, run_id, event_type, phase, severity, message,
		stdout, stderr, payload, created_at FROM hex_workspace_events
		WHERE tenant_id = ? AND run_id = ? ORDER BY sequence`, s.tenantID, runID).Scan(&rows).Error; err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	events := make([]HexWorkspaceEvent, 0, len(rows))
	for _, row := range rows {
		events = append(events, decodeHexWorkspaceEvent(row))
	}
	response.Success(c, http.StatusOK, gin.H{"events": events})
}

func (s *HexWorkspaceService) Approve(c *gin.Context) {
	var req hexApprovalRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	run, ok := s.findRun(c)
	if !ok {
		return
	}
	if !run.AuthorizationConfirmed {
		response.Error(c, response.ErrHexWorkspaceScopeRejected, fmt.Errorf("authorization confirmation is missing"))
		return
	}
	preview, err := tools.BuildAssessmentCommandPreview(tools.AssessmentTaskProposal{
		Tool: req.Tool, Target: req.Target, Ports: req.Ports, Path: req.Path, Scheme: req.Scheme,
	}, run.AllowedAssets, run.ExcludedAssets)
	if err != nil {
		response.Error(c, response.ErrHexWorkspaceScopeRejected, err)
		return
	}
	if preview.Fingerprint != req.CommandFingerprint {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, fmt.Errorf("command changed; refresh the preview before approving"))
		return
	}
	uid := c.GetUint64("uid")
	runID := c.Param("runID")
	var decisionID string
	if err := s.db.Raw(`SELECT d.id FROM hex_workspace_agent_decisions d
		JOIN hex_workspace_agents a ON a.id = d.agent_id AND a.tenant_id = d.tenant_id
		WHERE d.tenant_id = ? AND d.run_id = ? AND a.user_id = ? AND a.pending_decision_id = d.id
		  AND d.state = ? AND d.requires_approval = TRUE AND a.cancel_requested = FALSE
		  AND d.command_fingerprint = ?`,
		s.tenantID, runID, uid, agentAwaitingApproval, preview.Fingerprint).Row().Scan(&decisionID); err != nil &&
		!errors.Is(err, sql.ErrNoRows) {
		response.Error(c, response.ErrInternal, err)
		return
	}
	if decisionID == "" {
		var previousDecisionID string
		err := s.db.Raw(`SELECT d.id FROM hex_workspace_agent_decisions d
			JOIN hex_workspace_agents a ON a.id = d.agent_id AND a.tenant_id = d.tenant_id
			WHERE d.tenant_id = ? AND d.run_id = ? AND a.user_id = ? AND d.command_fingerprint = ?
			LIMIT 1`, s.tenantID, runID, uid, preview.Fingerprint).Row().Scan(&previousDecisionID)
		if err == nil && previousDecisionID != "" {
			response.Error(c, response.ErrNotPermitted, errors.New("agent decision is no longer awaiting approval"))
			return
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			response.Error(c, response.ErrInternal, err)
			return
		}
	}
	var result *gorm.DB
	if decisionID == "" {
		result = s.db.Exec(`INSERT INTO hex_workspace_approvals
			(tenant_id, run_id, user_id, action, command_preview, command_fingerprint, status)
			VALUES (?, ?, ?, ?, ?, ?, 'approved')`, s.tenantID, runID, uid,
			strings.TrimSpace(req.Action), preview.Command, preview.Fingerprint)
	} else {
		result = s.db.Exec(`INSERT INTO hex_workspace_approvals
			(tenant_id, run_id, user_id, action, command_preview, command_fingerprint, status, agent_decision_id)
			VALUES (?, ?, ?, ?, ?, ?, 'approved', ?)
			ON CONFLICT (tenant_id, agent_decision_id) WHERE agent_decision_id IS NOT NULL DO NOTHING`,
			s.tenantID, runID, uid, strings.TrimSpace(req.Action), preview.Command, preview.Fingerprint, decisionID)
	}
	if result.Error != nil {
		response.Error(c, response.ErrInternal, result.Error)
		return
	}
	if result.RowsAffected != 1 {
		response.Error(c, response.ErrNotPermitted, errors.New("approval already exists for the pending decision"))
		return
	}
	s.recordEvent(uid, runID, HexWorkspaceEvent{
		EventType: "audit", Phase: "approval", Severity: "WARN",
		Message: "Operator approval recorded; no command was executed.",
		Payload: json.RawMessage(`{"action":"approval.recorded","execution":"not_started"}`),
	})
	response.Success(c, http.StatusCreated, gin.H{
		"approved": true, "executionStarted": false, "commandFingerprint": preview.Fingerprint,
	})
}

func (s *HexWorkspaceService) PreviewCommand(c *gin.Context) {
	var req hexExecutionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	run, ok := s.findRun(c)
	if !ok {
		return
	}
	preview, err := tools.BuildAssessmentCommandPreview(tools.AssessmentTaskProposal{
		Tool: req.Tool, Target: req.Target, Ports: req.Ports, Path: req.Path, Scheme: req.Scheme,
	}, run.AllowedAssets, run.ExcludedAssets)
	if err != nil {
		response.Error(c, response.ErrHexWorkspaceScopeRejected, err)
		return
	}
	approved, err := s.hasCommandApproval(run.ID, c.GetUint64("uid"), preview.Fingerprint)
	if err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	response.Success(c, http.StatusOK, gin.H{
		"preview": preview, "approved": approved,
	})
}

func (s *HexWorkspaceService) hasCommandApproval(runID string, uid uint64, fingerprint string) (bool, error) {
	var approvalID int64
	err := s.db.Raw(`SELECT id FROM hex_workspace_approvals
		WHERE tenant_id = ? AND run_id = ? AND user_id = ? AND status = 'approved'
		  AND command_fingerprint = ? AND agent_decision_id IS NULL ORDER BY created_at DESC LIMIT 1`,
		s.tenantID, runID, uid, fingerprint).Row().Scan(&approvalID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return approvalID != 0, nil
}

func (s *HexWorkspaceService) consumeCommandApproval(runID string, uid uint64, fingerprint string) (bool, string, error) {
	consumed := false
	rejectionReason := "approval_missing"
	err := s.db.Transaction(func(tx *gorm.DB) error {
		var approval struct {
			ID     int64
			Status string
		}
		err := tx.Raw(`SELECT id, status FROM hex_workspace_approvals
			WHERE tenant_id = ? AND run_id = ? AND user_id = ?
			  AND command_fingerprint = ? AND agent_decision_id IS NULL ORDER BY created_at DESC LIMIT 1`,
			s.tenantID, runID, uid, fingerprint).Row().Scan(&approval.ID, &approval.Status)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if approval.Status != "approved" {
			if approval.Status == "consumed" {
				rejectionReason = "approval_replayed"
			} else {
				rejectionReason = "approval_not_approved"
			}
			return nil
		}
		result := tx.Exec(`UPDATE hex_workspace_approvals SET status = 'consumed'
			WHERE id = ? AND tenant_id = ? AND run_id = ? AND user_id = ? AND status = 'approved'
			  AND command_fingerprint = ? AND agent_decision_id IS NULL`,
			approval.ID, s.tenantID, runID, uid, fingerprint)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			rejectionReason = "approval_replayed"
			return nil
		}
		if err := tx.Exec(`UPDATE hex_workspace_runs
			SET status = 'running', current_phase = 'execution', updated_at = ?
			WHERE tenant_id = ? AND id = ?`,
			time.Now().UTC(), s.tenantID, runID).Error; err != nil {
			return err
		}
		consumed = true
		rejectionReason = ""
		return nil
	})
	return consumed, rejectionReason, err
}

func (s *HexWorkspaceService) Execute(c *gin.Context) {
	var req hexExecutionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	run, ok := s.findRun(c)
	if !ok {
		return
	}
	if !run.AuthorizationConfirmed {
		response.Error(c, response.ErrHexWorkspaceScopeRejected, fmt.Errorf("authorization confirmation is missing"))
		return
	}
	preview, err := tools.BuildAssessmentCommandPreview(tools.AssessmentTaskProposal{
		Tool: req.Tool, Target: req.Target, Ports: req.Ports, Path: req.Path, Scheme: req.Scheme,
	}, run.AllowedAssets, run.ExcludedAssets)
	if err != nil {
		response.Error(c, response.ErrHexWorkspaceScopeRejected, err)
		return
	}
	command := preview.Arguments

	s.mu.Lock()
	if _, running := s.executions[run.ID]; running {
		s.mu.Unlock()
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, fmt.Errorf("run already has an execution in progress"))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	s.executions[run.ID] = cancel
	s.mu.Unlock()

	uid := c.GetUint64("uid")
	consumed, rejectionReason, err := s.consumeCommandApproval(run.ID, uid, preview.Fingerprint)
	if err != nil {
		cancel()
		s.mu.Lock()
		delete(s.executions, run.ID)
		s.mu.Unlock()
		response.Error(c, response.ErrInternal, err)
		return
	}
	if !consumed {
		cancel()
		s.mu.Lock()
		delete(s.executions, run.ID)
		s.mu.Unlock()
		s.recordEvent(uid, run.ID, HexWorkspaceEvent{
			EventType: "audit", Phase: "approval", Severity: "WARN",
			Message: "Approved command execution was rejected.",
			Payload: mustJSON(map[string]any{
				"action": "execution.rejected", "reason": rejectionReason,
				"commandFingerprint": preview.Fingerprint,
			}),
		})
		response.Error(c, response.ErrNotPermitted, fmt.Errorf("exact command approval is required and may only be used once"))
		return
	}
	s.recordEvent(uid, run.ID, HexWorkspaceEvent{
		EventType: "execution", Phase: "execution", Severity: "INFO",
		Message: "Approved typed assessment command started.",
		Payload: mustJSON(map[string]any{"action": "execution.started", "argv": command}),
	})
	go s.executeAssessment(ctx, uid, run.ID, command)
	response.Success(c, http.StatusAccepted, gin.H{"executionStarted": true, "commandPreview": preview.Command})
}

func (s *HexWorkspaceService) CancelExecution(c *gin.Context) {
	run, ok := s.findRun(c)
	if !ok {
		return
	}
	s.mu.RLock()
	cancel := s.executions[run.ID]
	s.mu.RUnlock()
	if cancel == nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, fmt.Errorf("run has no active execution"))
		return
	}
	cancel()
	response.Success(c, http.StatusAccepted, gin.H{"cancellationRequested": true})
}

func (s *HexWorkspaceService) executeAssessment(ctx context.Context, uid uint64, runID string, command []string) {
	result := tools.ExecuteAssessment(ctx, command)
	cancelled := errors.Is(ctx.Err(), context.Canceled)
	status := "complete"
	severity := "INFO"
	message := "Approved assessment command completed."
	if cancelled {
		status, severity, message = "cancelled", "WARN", "Approved assessment command was cancelled."
	} else if result.ExitCode != 0 {
		status, severity, message = "failed", "ERROR", "Approved assessment command failed."
	}
	_ = s.db.Exec(`UPDATE hex_workspace_runs SET status = ?, current_phase = 'execution', updated_at = ? WHERE tenant_id = ? AND id = ?`,
		status, time.Now().UTC(), s.tenantID, runID).Error
	s.recordEvent(uid, runID, HexWorkspaceEvent{
		EventType: "execution", Phase: "execution", Severity: severity, Message: message,
		Stdout: result.Stdout, Stderr: result.Stderr,
		Payload: mustJSON(map[string]any{
			"action": "execution.finished", "argv": command, "exitCode": result.ExitCode,
			"duration": result.Duration.String(), "error": result.Stderr,
		}),
	})
	s.mu.Lock()
	delete(s.executions, runID)
	s.mu.Unlock()
}

func mustJSON(value any) json.RawMessage {
	data, _ := json.Marshal(value)
	return data
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (s *HexWorkspaceService) ListTools(c *gin.Context) {
	ctx := context.Background()
	if c.Request != nil {
		ctx = c.Request.Context()
	}
	inventory := tools.AssessmentToolInventory(ctx)
	var reconnaissanceRegistry []map[string]any
	bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	raw, err := tools.CallKaliLab(bounded, "lab_status", map[string]any{"identity": map[string]any{"tenant": s.tenantID, "runId": "inventory", "ownerId": c.GetUint64("uid")}}, "")
	if err == nil {
		var status struct {
			ReconnaissanceRegistry []map[string]any `json:"reconnaissanceRegistry"`
			Capabilities           []struct {
				Name      string `json:"name"`
				Binary    string `json:"binary"`
				Available bool   `json:"available"`
				Category  string `json:"category"`
				Version   string `json:"version"`
			} `json:"capabilities"`
		}
		if json.Unmarshal(raw, &status) == nil {
			reconnaissanceRegistry = status.ReconnaissanceRegistry
			for _, cap := range status.Capabilities {
				health := "unavailable"
				if cap.Available {
					health = "available"
				}
				inventory = append(inventory, tools.AssessmentToolStatus{Name: cap.Name, Binary: cap.Binary, Group: cap.Category, Version: cap.Version, Location: "kali-host", ReadOnly: true, RequiresApproval: true, Health: health, Purpose: "Reviewed scoped adapter; exact operator approval required"})
			}
		}
	}
	response.Success(c, http.StatusOK, gin.H{"tools": inventory, "reconnaissanceRegistry": reconnaissanceRegistry})
}

func (s *HexWorkspaceService) ListModels(c *gin.Context) {
	endpoint, err := tools.AssessmentModelBaseURL()
	if err != nil {
		response.Error(c, response.ErrInternal, errors.New("model configuration invalid"))
		return
	}
	if os.Getenv("HEXB_OLLAMA_VIA_KALI_MCP") == "true" {
		endpoint = "authenticated TLS MCP broker"
	}
	response.Success(c, http.StatusOK, gin.H{"models": []gin.H{{"name": tools.AssessmentModelName(), "endpoint": endpoint, "configured": true, "health": "unverified until an inference test", "configuration": "Operator settings; no credentials returned"}}})
}

func (s *HexWorkspaceService) ListArtifacts(c *gin.Context) {
	limit, offset := 100, 0
	if value, err := strconv.Atoi(c.Query("offset")); err == nil && value >= 0 {
		offset = value
	}
	var rows []struct {
		RunID       string
		OperationID string
		Status      string
		Result      string
		UpdatedAt   time.Time
	}
	if err := s.db.Raw(`SELECT run_id,operation_id,status,result,updated_at FROM hex_workspace_lab_executions WHERE tenant_id=? AND owner_user_id=? AND status IN ('complete','failed','blocked','cancelled','interrupted','needs_review') ORDER BY updated_at DESC LIMIT ? OFFSET ?`, s.tenantID, c.GetUint64("uid"), limit, offset).Scan(&rows).Error; err != nil && !gorm.IsRecordNotFoundError(err) {
		response.Error(c, response.ErrInternal, errors.New("evidence inventory unavailable"))
		return
	}
	artifacts := []gin.H{}
	for _, row := range rows {
		var result map[string]any
		_ = json.Unmarshal([]byte(row.Result), &result)
		checksum := result["evidenceChecksum"]
		if checksum == nil {
			checksum = result["snapshotSha256"]
		}
		artifacts = append(artifacts, gin.H{"runId": row.RunID, "executionId": row.OperationID, "status": row.Status, "evidenceId": result["evidenceId"], "checksum": checksum, "updatedAt": row.UpdatedAt, "url": "/runs/" + row.RunID, "evidenceUrl": "/api/v1/hex/workspace/runs/" + row.RunID + "/lab/operations/" + row.OperationID})
	}
	response.Success(c, http.StatusOK, gin.H{"artifacts": artifacts, "offset": offset, "limit": limit, "hasMore": len(rows) == limit})
}

func (s *HexWorkspaceService) StreamEvents(c *gin.Context) {
	if _, ok := s.findRun(c); !ok {
		return
	}
	runID := c.Param("runID")
	lastID, _ := strconv.ParseInt(c.GetHeader("Last-Event-ID"), 10, 64)
	if lastID < 0 {
		lastID = 0
	}

	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")
	c.Status(http.StatusOK)

	ch := make(chan HexWorkspaceEvent, 32)
	s.subscribe(runID, ch)
	defer s.unsubscribe(runID, ch)

	for _, event := range s.eventsAfter(runID, lastID) {
		if event.Sequence > lastID {
			if !writeHexSSE(c, event) {
				return
			}
			lastID = event.Sequence
		}
	}
	c.Writer.Flush()

	for {
		select {
		case <-c.Request.Context().Done():
			return
		case event := <-ch:
			if event.Sequence <= lastID {
				continue
			}
			if !writeHexSSE(c, event) {
				return
			}
			lastID = event.Sequence
		}
	}
}

func (s *HexWorkspaceService) findRun(c *gin.Context) (HexWorkspaceRun, bool) {
	var row hexWorkspaceRunRow
	if err := s.db.Raw(`SELECT id, program, target, allowed_assets, excluded_assets, notes, mode, autonomy_mode,
		authorization_confirmed, status, current_phase, created_at, updated_at FROM hex_workspace_runs
		WHERE tenant_id = ? AND user_id = ? AND id = ?`, s.tenantID, c.GetUint64("uid"), c.Param("runID")).Scan(&row).Error; err != nil {
		if gorm.IsRecordNotFoundError(err) {
			response.Error(c, response.ErrHexWorkspaceNotFound, nil)
			return HexWorkspaceRun{}, false
		}
		response.Error(c, response.ErrInternal, errors.New("workspace database unavailable"))
		return HexWorkspaceRun{}, false
	}
	if row.ID == "" {
		response.Error(c, response.ErrHexWorkspaceNotFound, nil)
		return HexWorkspaceRun{}, false
	}
	run, err := decodeHexWorkspaceRun(row)
	if err != nil {
		response.Error(c, response.ErrInternal, err)
		return HexWorkspaceRun{}, false
	}
	s.applyAutonomyMode(&run)
	return run, true
}

func (s *HexWorkspaceService) recordEvent(uid uint64, runID string, event HexWorkspaceEvent) HexWorkspaceEvent {
	payload := event.Payload
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	var saved HexWorkspaceEvent
	row := s.db.Raw(`INSERT INTO hex_workspace_events
		(tenant_id, run_id, user_id, event_type, phase, severity, message, stdout, stderr, payload)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING sequence, created_at`,
		s.tenantID, runID, uid, event.EventType, event.Phase, event.Severity,
		event.Message, event.Stdout, event.Stderr, string(payload)).Row()
	if err := row.Scan(&saved.Sequence, &saved.CreatedAt); err != nil {
		return HexWorkspaceEvent{}
	}
	saved.RunID, saved.EventType, saved.Phase, saved.Severity = runID, event.EventType, event.Phase, event.Severity
	saved.Message, saved.Stdout, saved.Stderr, saved.Payload = event.Message, event.Stdout, event.Stderr, payload
	s.publish(saved)
	return saved
}

func (s *HexWorkspaceService) eventsAfter(runID string, after int64) []HexWorkspaceEvent {
	var rows []hexWorkspaceEventRow
	if err := s.db.Raw(`SELECT sequence, run_id, event_type, phase, severity, message,
		stdout, stderr, payload, created_at FROM hex_workspace_events
		WHERE tenant_id = ? AND run_id = ? AND sequence > ? ORDER BY sequence`,
		s.tenantID, runID, after).Scan(&rows).Error; err != nil {
		return nil
	}
	result := make([]HexWorkspaceEvent, 0, len(rows))
	for _, row := range rows {
		result = append(result, decodeHexWorkspaceEvent(row))
	}
	return result
}

func (s *HexWorkspaceService) subscribe(runID string, ch chan HexWorkspaceEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.subscribers[runID] == nil {
		s.subscribers[runID] = make(map[chan HexWorkspaceEvent]struct{})
	}
	s.subscribers[runID][ch] = struct{}{}
}

func (s *HexWorkspaceService) unsubscribe(runID string, ch chan HexWorkspaceEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.subscribers[runID], ch)
	close(ch)
}

func (s *HexWorkspaceService) publish(event HexWorkspaceEvent) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch := range s.subscribers[event.RunID] {
		select {
		case ch <- event:
		default:
			// A slow SSE client must not block persistence or other subscribers.
		}
	}
}

func writeHexSSE(c *gin.Context, event HexWorkspaceEvent) bool {
	payload, err := json.Marshal(event)
	if err != nil {
		return false
	}
	if _, err := fmt.Fprintf(c.Writer, "id: %d\nevent: workspace\ndata: %s\n\n", event.Sequence, payload); err != nil {
		return false
	}
	c.Writer.Flush()
	return true
}

func decodeHexWorkspaceRun(row hexWorkspaceRunRow) (HexWorkspaceRun, error) {
	var allowed, excluded []string
	if err := json.Unmarshal(row.AllowedAssets, &allowed); err != nil {
		return HexWorkspaceRun{}, err
	}
	if err := json.Unmarshal(row.ExcludedAssets, &excluded); err != nil {
		return HexWorkspaceRun{}, err
	}
	return HexWorkspaceRun{ID: row.ID, Program: row.Program, Target: row.Target,
		AllowedAssets: allowed, ExcludedAssets: excluded, Notes: row.Notes, Mode: row.Mode,
		AutonomyMode:           normalizedAutonomyMode(row.AutonomyMode),
		AuthorizationConfirmed: row.AuthorizationConfirmed,
		Status:                 row.Status, CurrentPhase: row.CurrentPhase, CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt}, nil
}

func normalizedAutonomyMode(mode string) string {
	mode = strings.ToUpper(strings.TrimSpace(mode))
	switch mode {
	case hexAutonomyManual, hexAutonomySemi, hexAutonomyFull:
		return mode
	default:
		return hexAutonomyManual
	}
}

func (s *HexWorkspaceService) applyAutonomyMode(run *HexWorkspaceRun) {
	if run != nil {
		run.AutonomyMode = normalizedAutonomyMode(run.AutonomyMode)
	}
}

func autonomyRequiresApproval(mode string, preview tools.AssessmentCommandPreview) bool {
	switch normalizedAutonomyMode(mode) {
	case hexAutonomyManual:
		return true
	case hexAutonomySemi:
		return preview.RequiresApproval
	case hexAutonomyFull:
		return preview.RequiresApproval
	default:
		return true
	}
}

func decodeHexWorkspaceEvent(row hexWorkspaceEventRow) HexWorkspaceEvent {
	payload := json.RawMessage(row.Payload)
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	return HexWorkspaceEvent{Sequence: row.Sequence, RunID: row.RunID, EventType: row.EventType,
		Phase: row.Phase, Severity: row.Severity, Message: row.Message, Stdout: row.Stdout,
		Stderr: row.Stderr, Payload: payload, CreatedAt: row.CreatedAt}
}

func newHexWorkspaceID() (string, error) {
	buffer := make([]byte, 16)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}
	return hex.EncodeToString(buffer), nil
}

func hexScopeContains(target string, allowed []string) bool {
	targetHost, targetPath := normalizeHexAsset(target)
	if targetHost == "" {
		return false
	}
	targetIP := net.ParseIP(targetHost)
	for _, asset := range allowed {
		asset = strings.TrimSpace(asset)
		if targetIP != nil {
			if _, network, err := net.ParseCIDR(asset); err == nil && network.IP.To4() != nil && network.Contains(targetIP) && targetPath == "" {
				return true
			}
		}
		wildcard := strings.HasPrefix(asset, "*.")
		if wildcard {
			asset = strings.TrimPrefix(asset, "*.")
		}
		assetHost, assetPath := normalizeHexAsset(asset)
		if assetHost == "" || !hexHostMatches(targetHost, assetHost, wildcard) {
			continue
		}
		if assetPath == "" || hexPathMatches(targetPath, assetPath) {
			return true
		}
	}
	return false
}

func normalizeHexAsset(value string) (string, string) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return "", ""
	}
	value = strings.TrimPrefix(value, "*.")
	parsed, err := url.Parse(value)
	if err == nil && parsed.Hostname() != "" {
		return strings.TrimSuffix(parsed.Hostname(), "."), strings.TrimSuffix(parsed.EscapedPath(), "/")
	}
	if strings.Contains(value, "/") {
		parts := strings.SplitN(value, "/", 2)
		return strings.TrimSuffix(parts[0], "."), "/" + strings.Trim(parts[1], "/")
	}
	return strings.TrimSuffix(value, "."), ""
}

func hexHostMatches(target, asset string, wildcard bool) bool {
	return target == asset || wildcard && strings.HasSuffix(target, "."+asset)
}

func validateHexAsset(value string) error {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 512 || strings.ContainsAny(value, "\r\n\x00\\") {
		return fmt.Errorf("scope entries must be a single hostname, IPv4 address, IPv4 CIDR, or HTTP(S) URL path")
	}
	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Port() != "" {
			return fmt.Errorf("scope URLs must use HTTP(S), have no credentials, port, query, or fragment")
		}
		if parsed.Path != "" && (strings.Contains(parsed.Path, "..") || strings.Contains(parsed.Path, "//")) {
			return fmt.Errorf("scope URL path is ambiguous")
		}
		value = parsed.Hostname()
	}
	wildcard := strings.HasPrefix(value, "*.")
	if wildcard {
		value = strings.TrimPrefix(value, "*.")
	}
	if ip, network, err := net.ParseCIDR(value); err == nil {
		if wildcard || ip.To4() == nil || network.IP.To4() == nil {
			return fmt.Errorf("only IPv4 CIDR ranges are supported by the current execution adapters")
		}
		return nil
	}
	if ip := net.ParseIP(value); ip != nil {
		if wildcard || ip.To4() == nil {
			return fmt.Errorf("only IPv4 addresses are supported by the current execution adapters")
		}
		return nil
	}
	if len(value) > 253 || strings.Contains(value, "*") {
		return fmt.Errorf("wildcards must be a leading *. on a DNS name")
	}
	for _, label := range strings.Split(strings.TrimSuffix(strings.ToLower(value), "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid DNS scope entry")
		}
		for _, char := range label {
			if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-') {
				return fmt.Errorf("invalid DNS scope entry")
			}
		}
	}
	return nil
}

func hexPathMatches(target, allowed string) bool {
	if allowed == "" || allowed == "/" {
		return true
	}
	return target == allowed || strings.HasPrefix(target, allowed+"/")
}
