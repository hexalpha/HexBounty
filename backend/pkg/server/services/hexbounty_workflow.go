package services

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"hexbounty/pkg/server/response"
	"hexbounty/pkg/tools"

	"github.com/gin-gonic/gin"
	"github.com/jinzhu/gorm"
	"github.com/sirupsen/logrus"
)

type workflowTask struct {
	ID              string                     `json:"id"`
	ExecutionID     string                     `json:"executionId"`
	IdempotencyKey  string                     `json:"idempotencyKey"`
	RunID           string                     `json:"runId"`
	Tool            string                     `json:"tool"`
	Target          string                     `json:"target"`
	Ports           []int                      `json:"ports,omitempty"`
	Path            string                     `json:"path,omitempty"`
	Scheme          string                     `json:"scheme,omitempty"`
	DependsOn       string                     `json:"dependsOn,omitempty"`
	Status          string                     `json:"status"`
	Attempts        int                        `json:"attempts"`
	MaxAttempts     int                        `json:"maxAttempts"`
	CancelRequested bool                       `json:"cancelRequested"`
	Stdout          string                     `json:"stdout,omitempty"`
	Stderr          string                     `json:"stderr,omitempty"`
	ExitCode        int                        `json:"exitCode"`
	DurationMS      int64                      `json:"durationMs"`
	Error           string                     `json:"error,omitempty"`
	CreatedAt       time.Time                  `json:"createdAt"`
	StartedAt       *time.Time                 `json:"startedAt,omitempty"`
	CompletedAt     *time.Time                 `json:"completedAt,omitempty"`
	Evidence        []tools.AssessmentEvidence `json:"evidence,omitempty"`
}

type workflowTaskRequest struct {
	Ref           string   `json:"ref,omitempty"`
	Action        string   `json:"action,omitempty" binding:"max=32"`
	Tool          string   `json:"tool,omitempty" binding:"max=32"`
	Target        string   `json:"target" binding:"required,max=253"`
	Ports         []int    `json:"ports,omitempty"`
	Path          string   `json:"path,omitempty"`
	Scheme        string   `json:"scheme,omitempty"`
	DependsOn     string   `json:"dependsOn,omitempty"`
	DependsOnRefs []string `json:"depends_on,omitempty"`
}

type workflowCreateRequest struct {
	Tasks []workflowTaskRequest `json:"tasks" binding:"required,min=1,max=16"`
}

type workflowTaskRow struct {
	ID              string     `gorm:"column:id"`
	ExecutionID     string     `gorm:"column:execution_id"`
	IdempotencyKey  string     `gorm:"column:idempotency_key"`
	RunID           string     `gorm:"column:run_id"`
	Tool            string     `gorm:"column:tool"`
	Target          string     `gorm:"column:target"`
	Ports           []byte     `gorm:"column:ports"`
	Path            string     `gorm:"column:path"`
	Scheme          string     `gorm:"column:scheme"`
	DependsOn       string     `gorm:"column:depends_on"`
	Status          string     `gorm:"column:status"`
	Attempts        int        `gorm:"column:attempts"`
	MaxAttempts     int        `gorm:"column:max_attempts"`
	CancelRequested bool       `gorm:"column:cancel_requested"`
	Stdout          string     `gorm:"column:stdout"`
	Stderr          string     `gorm:"column:stderr"`
	ExitCode        int        `gorm:"column:exit_code"`
	DurationMS      int64      `gorm:"column:duration_ms"`
	Error           string     `gorm:"column:error"`
	CreatedAt       time.Time  `gorm:"column:created_at"`
	StartedAt       *time.Time `gorm:"column:started_at"`
	CompletedAt     *time.Time `gorm:"column:completed_at"`
}

type workflowEvidenceRow struct {
	Tool   string `gorm:"column:tool"`
	Target string `gorm:"column:target"`
	Data   []byte `gorm:"column:data"`
}

func validateWorkflowDependencyGraph(dependencies [][]int) error {
	state := make([]uint8, len(dependencies))
	var visit func(int) error
	visit = func(index int) error {
		if state[index] == 1 {
			return fmt.Errorf("workflow dependency cycle detected")
		}
		if state[index] == 2 {
			return nil
		}
		state[index] = 1
		for _, dependency := range dependencies[index] {
			if dependency < 0 || dependency >= len(dependencies) {
				return fmt.Errorf("workflow dependency index is invalid")
			}
			if err := visit(dependency); err != nil {
				return err
			}
		}
		state[index] = 2
		return nil
	}
	for index := range dependencies {
		if err := visit(index); err != nil {
			return err
		}
	}
	return nil
}

func workflowDependencyIDs(encoded string) []string {
	if encoded == "" {
		return nil
	}
	var dependencies []string
	if strings.HasPrefix(encoded, "[") && json.Unmarshal([]byte(encoded), &dependencies) == nil {
		return dependencies
	}
	return []string{encoded}
}

func (s *HexWorkspaceService) CreateWorkflow(c *gin.Context) {
	var req workflowCreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	run, ok := s.findRun(c)
	if !ok {
		return
	}
	if !run.AuthorizationConfirmed {
		response.Error(c, response.ErrHexWorkspaceScopeRejected, fmt.Errorf("explicit authorization confirmation is required"))
		return
	}
	type queuedTask struct {
		id             string
		executionID    string
		idempotencyKey string
		request        workflowTaskRequest
		toolName       string
		scheme         string
		depends        string
	}
	queued := make([]queuedTask, 0, len(req.Tasks))
	ids := make([]string, 0, len(req.Tasks))
	references := make(map[string]int, len(req.Tasks))
	dependencyIndexes := make([][]int, len(req.Tasks))
	for index, task := range req.Tasks {
		if task.Action != "" {
			if task.Tool != "" && task.Tool != task.Action {
				response.Error(c, response.ErrHexWorkspaceInvalidRequest, fmt.Errorf("task %q has conflicting action and tool", task.Ref))
				return
			}
			task.Tool = task.Action
			req.Tasks[index].Tool = task.Action
		}
		if task.Ref != "" {
			if len(task.Ref) > 80 || strings.TrimSpace(task.Ref) != task.Ref {
				response.Error(c, response.ErrHexWorkspaceInvalidRequest, fmt.Errorf("task reference is invalid"))
				return
			}
			if _, exists := references[task.Ref]; exists {
				response.Error(c, response.ErrHexWorkspaceInvalidRequest, fmt.Errorf("duplicate task reference %q", task.Ref))
				return
			}
			references[task.Ref] = index
		}
	}
	for index, task := range req.Tasks {
		for _, dependency := range task.DependsOnRefs {
			dependencyIndex, exists := references[dependency]
			if !exists {
				response.Error(c, response.ErrHexWorkspaceInvalidRequest, fmt.Errorf("unknown dependency reference %q", dependency))
				return
			}
			dependencyIndexes[index] = append(dependencyIndexes[index], dependencyIndex)
		}
	}
	if err := validateWorkflowDependencyGraph(dependencyIndexes); err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	generatedIDs := make([]string, len(req.Tasks))
	for index := range generatedIDs {
		id, err := newHexWorkspaceID()
		if err != nil {
			response.Error(c, response.ErrInternal, err)
			return
		}
		generatedIDs[index] = id
	}
	for index, task := range req.Tasks {
		if task.Tool == "" {
			response.Error(c, response.ErrHexWorkspaceInvalidRequest, fmt.Errorf("task action is required"))
			return
		}
		preview, err := tools.BuildAssessmentCommandPreview(
			tools.AssessmentTaskProposal{Tool: task.Tool, Target: task.Target, Ports: task.Ports, Path: task.Path, Scheme: task.Scheme},
			run.AllowedAssets, run.ExcludedAssets,
		)
		if err != nil {
			response.Error(c, response.ErrHexWorkspaceScopeRejected, err)
			return
		}
		if !preview.ReadOnly {
			response.Error(c, response.ErrNotPermitted, fmt.Errorf("workflow tool %q is not read-only", preview.Tool))
			return
		}
		if preview.RequiresApproval {
			approved, err := s.hasCommandApproval(run.ID, c.GetUint64("uid"), preview.Fingerprint)
			if err != nil {
				response.Error(c, response.ErrInternal, err)
				return
			}
			if !approved {
				response.Error(c, response.ErrNotPermitted, fmt.Errorf("exact command approval is required for workflow tool %q", preview.Tool))
				return
			}
		}
		if len(task.DependsOnRefs) == 0 && task.DependsOn != "" && !containsString(ids, task.DependsOn) {
			response.Error(c, response.ErrHexWorkspaceInvalidRequest, fmt.Errorf("dependency %q must be an earlier task in this workflow", task.DependsOn))
			return
		}
		id := generatedIDs[index]
		idempotencyKey := "workflow:" + id
		depends := append([]string(nil), task.DependsOnRefs...)
		if len(depends) > 0 {
			resolved := make([]string, 0, len(depends))
			for _, dependencyRef := range depends {
				dependencyIndex := references[dependencyRef]
				resolved = append(resolved, generatedIDs[dependencyIndex])
			}
			encoded, err := json.Marshal(resolved)
			if err != nil {
				response.Error(c, response.ErrInternal, err)
				return
			}
			queued = append(queued, queuedTask{
				id: id, executionID: id, idempotencyKey: idempotencyKey, request: task, toolName: preview.Tool, scheme: normalizedWorkflowScheme(preview.Tool, task.Scheme),
				depends: string(encoded),
			})
		} else {
			queued = append(queued, queuedTask{
				id: id, executionID: id, idempotencyKey: idempotencyKey, request: task, toolName: preview.Tool, scheme: normalizedWorkflowScheme(preview.Tool, task.Scheme),
				depends: task.DependsOn,
			})
		}
		ids = append(ids, id)
	}
	if err := s.db.Transaction(func(tx *gorm.DB) error {
		for _, task := range queued {
			ports, err := json.Marshal(task.request.Ports)
			if err != nil {
				return err
			}
			if err := tx.Exec(`INSERT INTO hex_workspace_workflow_tasks
				(id, execution_id, idempotency_key, tenant_id, run_id, user_id, tool, target, ports, path, scheme, depends_on, max_attempts)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				task.id, task.executionID, task.idempotencyKey, s.tenantID, run.ID, c.GetUint64("uid"), task.toolName,
				task.request.Target, string(ports), task.request.Path, task.scheme, task.depends, 2).Error; err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	s.recordEvent(c.GetUint64("uid"), run.ID, HexWorkspaceEvent{
		EventType: "workflow", Phase: "execution", Severity: "INFO",
		Message: "Read-only workflow queued.",
		Payload: mustJSON(map[string]any{"taskIds": ids}),
	})
	for _, id := range ids {
		go s.runWorkflowTask(id)
	}
	taskIDsByReference := make(map[string]string, len(references))
	for ref, index := range references {
		taskIDsByReference[ref] = queued[index].id
	}
	response.Success(c, http.StatusAccepted, gin.H{
		"taskIds": ids, "taskIdsByReference": taskIDsByReference,
	})
}

func (s *HexWorkspaceService) ListWorkflowTasks(c *gin.Context) {
	if _, ok := s.findRun(c); !ok {
		return
	}
	var rows []workflowTaskRow
	if err := s.db.Raw(`SELECT id, execution_id, idempotency_key, run_id, tool, target, ports, path, scheme, depends_on, status, attempts, max_attempts,
		cancel_requested, stdout, stderr, exit_code, duration_ms, error, created_at, started_at, completed_at
		FROM hex_workspace_workflow_tasks WHERE tenant_id = ? AND run_id = ? AND user_id = ?
		ORDER BY created_at`, s.tenantID, c.Param("runID"), c.GetUint64("uid")).Scan(&rows).Error; err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	tasks := make([]workflowTask, 0, len(rows))
	for _, row := range rows {
		task := workflowTaskFromRow(row)
		var evidenceRows []workflowEvidenceRow
		if err := s.db.Raw(`SELECT tool, target, data FROM hex_workspace_workflow_evidence
			WHERE tenant_id = ? AND task_id = ? ORDER BY created_at`,
			s.tenantID, row.ID).Scan(&evidenceRows).Error; err != nil {
			response.Error(c, response.ErrInternal, err)
			return
		}
		for _, evidenceRow := range evidenceRows {
			var data map[string]any
			if err := json.Unmarshal(evidenceRow.Data, &data); err != nil {
				response.Error(c, response.ErrInternal, err)
				return
			}
			task.Evidence = append(task.Evidence, tools.AssessmentEvidence{
				Tool: evidenceRow.Tool, Target: evidenceRow.Target, Data: data,
			})
		}
		tasks = append(tasks, task)
	}
	response.Success(c, http.StatusOK, gin.H{"tasks": tasks})
}

func (s *HexWorkspaceService) CancelWorkflowTask(c *gin.Context) {
	if _, ok := s.findRun(c); !ok {
		return
	}
	update := s.db.Exec(`UPDATE hex_workspace_workflow_tasks SET cancel_requested = TRUE
		WHERE tenant_id = ? AND run_id = ? AND user_id = ? AND id = ? AND status IN ('queued', 'running')`,
		s.tenantID, c.Param("runID"), c.GetUint64("uid"), c.Param("taskID"))
	if update.Error != nil {
		response.Error(c, response.ErrInternal, update.Error)
		return
	}
	if update.RowsAffected == 0 {
		response.Success(c, http.StatusAccepted, gin.H{"cancellationRequested": false})
		return
	}
	s.workflowMu.Lock()
	if cancel := s.workflowCancels[c.Param("taskID")]; cancel != nil {
		cancel()
	}
	s.workflowMu.Unlock()
	response.Success(c, http.StatusAccepted, gin.H{"cancellationRequested": true})
}

func (s *HexWorkspaceService) runWorkflowTask(taskID string) {
	var row workflowTaskRow
	if err := s.db.Raw(`SELECT id, execution_id, idempotency_key, run_id, tool, target, ports, path, scheme, depends_on, status, attempts, max_attempts,
		cancel_requested, created_at FROM hex_workspace_workflow_tasks
		WHERE tenant_id = ? AND id = ?`, s.tenantID, taskID).Scan(&row).Error; err != nil {
		logrus.WithError(err).WithField("task_id", taskID).Error("failed to load HexBounty workflow task")
		return
	}
	if row.ID == "" {
		return
	}
	if row.CancelRequested {
		s.finishWorkflowTask(taskID, "cancelled", -1, "", "cancellation requested", 0)
		return
	}
	for _, dependencyID := range workflowDependencyIDs(row.DependsOn) {
		dependencyDeadline := time.Now().Add(2 * time.Minute)
		for {
			var dependency struct {
				Status string `gorm:"column:status"`
			}
			if err := s.db.Raw(`SELECT status FROM hex_workspace_workflow_tasks WHERE tenant_id = ? AND id = ?`,
				s.tenantID, dependencyID).Scan(&dependency).Error; err != nil {
				s.finishWorkflowTask(taskID, "failed", -1, "", err.Error(), 0)
				return
			}
			if dependency.Status == "" {
				s.finishWorkflowTask(taskID, "failed", -1, "", "dependency task was not found", 0)
				return
			}
			if dependency.Status == "complete" {
				break
			}
			if dependency.Status == "failed" || dependency.Status == "cancelled" {
				s.finishWorkflowTask(taskID, "failed", -1, "", "dependency did not complete", 0)
				return
			}
			if row.Tool == "httpx" || row.Tool == "whatweb" || row.Tool == "nuclei" {
				var evidenceCount int
				if err := s.db.Raw(`SELECT COUNT(*) FROM hex_workspace_workflow_evidence
					WHERE tenant_id=? AND task_id=?`, s.tenantID, dependencyID).Row().Scan(&evidenceCount); err != nil || evidenceCount == 0 {
					s.finishWorkflowTask(taskID, "failed", -1, "", "dependency completed without structured evidence", 0)
					return
				}
			}
			if workflowTaskCancelled(s.db, s.tenantID, taskID) {
				s.finishWorkflowTask(taskID, "cancelled", -1, "", "cancellation requested", 0)
				return
			}
			if time.Now().After(dependencyDeadline) {
				s.finishWorkflowTask(taskID, "failed", -1, "", "dependency did not complete before timeout", 0)
				return
			}
			select {
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	var run hexWorkspaceRunRow
	if err := s.db.Raw(`SELECT id, authorization_confirmed, allowed_assets, excluded_assets FROM hex_workspace_runs WHERE tenant_id = ? AND id = ?`,
		s.tenantID, row.RunID).Scan(&run).Error; err != nil {
		s.finishWorkflowTask(taskID, "failed", -1, "", err.Error(), 0)
		return
	}
	if run.ID == "" || !run.AuthorizationConfirmed {
		s.finishWorkflowTask(taskID, "failed", -1, "", "workflow run was not found", 0)
		return
	}
	runData, err := decodeHexWorkspaceRun(run)
	if err != nil {
		s.finishWorkflowTask(taskID, "failed", -1, "", err.Error(), 0)
		return
	}
	var ports []int
	if err := json.Unmarshal(row.Ports, &ports); err != nil {
		s.finishWorkflowTask(taskID, "failed", -1, "", fmt.Sprintf("decode task ports: %v", err), 0)
		return
	}
	command, _, err := tools.BuildAssessmentCommand(
		tools.AssessmentTaskProposal{Tool: row.Tool, Target: row.Target, Ports: ports, Path: row.Path, Scheme: row.Scheme},
		runData.AllowedAssets, runData.ExcludedAssets,
	)
	if err != nil {
		s.finishWorkflowTask(taskID, "failed", -1, "", err.Error(), 0)
		return
	}
	if row.Attempts >= row.MaxAttempts {
		s.finishWorkflowTask(taskID, "failed", -1, "", "attempt limit exhausted before recovery", 0)
		return
	}
	for attempt := row.Attempts + 1; attempt <= row.MaxAttempts; attempt++ {
		if workflowTaskCancelled(s.db, s.tenantID, taskID) {
			s.finishWorkflowTask(taskID, "cancelled", -1, "", "cancellation requested", 0)
			return
		}
		now := time.Now().UTC()
		var update *gorm.DB
		if attempt == row.Attempts+1 {
			update = s.db.Exec(`UPDATE hex_workspace_workflow_tasks SET status = 'running', attempts = ?, started_at = ?
				WHERE tenant_id = ? AND id = ? AND status = 'queued' AND attempts = ?`,
				attempt, now, s.tenantID, taskID, row.Attempts)
		} else {
			update = s.db.Exec(`UPDATE hex_workspace_workflow_tasks SET attempts = ?
				WHERE tenant_id = ? AND id = ? AND status = 'running' AND attempts = ?`,
				attempt, s.tenantID, taskID, attempt-1)
		}
		if update.Error != nil {
			s.finishWorkflowTask(taskID, "failed", -1, "", update.Error.Error(), 0)
			return
		}
		if update.RowsAffected == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		s.workflowMu.Lock()
		if s.workflowCancels == nil {
			s.workflowCancels = make(map[string]context.CancelFunc)
		}
		s.workflowCancels[taskID] = cancel
		s.workflowMu.Unlock()
		if workflowTaskCancelled(s.db, s.tenantID, taskID) {
			cancel()
			s.workflowMu.Lock()
			delete(s.workflowCancels, taskID)
			s.workflowMu.Unlock()
			s.finishWorkflowTask(taskID, "cancelled", -1, "", "cancellation requested", 0)
			return
		}
		execute := s.workflowExecutor
		if execute == nil {
			execute = tools.ExecuteAssessment
		}
		result := execute(ctx, command)
		cancel()
		s.workflowMu.Lock()
		delete(s.workflowCancels, taskID)
		s.workflowMu.Unlock()
		if workflowTaskCancelled(s.db, s.tenantID, taskID) {
			s.finishWorkflowTask(taskID, "cancelled", result.ExitCode, result.Stdout, result.Stderr, result.Duration.Milliseconds())
			return
		}
		if result.ExitCode == 0 {
			if err := s.persistWorkflowEvidence(taskID, row.RunID, row.Tool, row.Target, result.Stdout); err != nil {
				s.failWorkflowTaskWithResult(taskID, result, err)
				return
			}
			s.finishWorkflowTask(taskID, "complete", result.ExitCode, result.Stdout, result.Stderr, result.Duration.Milliseconds())
			return
		}
		if attempt == row.MaxAttempts {
			s.finishWorkflowTask(taskID, "failed", result.ExitCode, result.Stdout, result.Stderr, result.Duration.Milliseconds())
			return
		}
	}
	s.finishWorkflowTask(taskID, "failed", -1, "", "attempt limit exhausted", 0)
}

func (s *HexWorkspaceService) recoverWorkflowTasks() {
	var interrupted []struct {
		ID             string `gorm:"column:id"`
		RunID          string `gorm:"column:run_id"`
		UserID         uint64 `gorm:"column:user_id"`
		ExecutionID    string `gorm:"column:execution_id"`
		IdempotencyKey string `gorm:"column:idempotency_key"`
	}
	if err := s.db.Raw(`SELECT id, run_id, user_id, execution_id, idempotency_key
		FROM hex_workspace_workflow_tasks WHERE tenant_id = ? AND status = 'running'`, s.tenantID).
		Scan(&interrupted).Error; err != nil {
		logrus.WithError(err).Error("failed to load interrupted HexBounty executions")
		return
	}
	for _, task := range interrupted {
		result := s.db.Exec(`UPDATE hex_workspace_workflow_tasks
			SET status = 'needs_review',
			    error = 'execution outcome is uncertain after application restart; automatic redispatch was suppressed',
			    completed_at = CURRENT_TIMESTAMP
			WHERE tenant_id = ? AND id = ? AND status = 'running'`, s.tenantID, task.ID)
		if result.Error != nil {
			logrus.WithError(result.Error).WithField("task_id", task.ID).Error("failed to mark interrupted HexBounty execution for review")
			continue
		}
		if result.RowsAffected == 0 {
			continue
		}
		event := s.recordEvent(task.UserID, task.RunID, HexWorkspaceEvent{
			EventType: "workflow", Phase: "recovery", Severity: "WARN",
			Message: "Interrupted execution outcome is uncertain; the task was not redispatched and requires review.",
			Payload: mustJSON(map[string]string{
				"taskId": task.ID, "executionId": task.ExecutionID, "idempotencyKey": task.IdempotencyKey,
				"status": "needs_review",
			}),
		})
		if event.Sequence == 0 {
			logrus.WithField("task_id", task.ID).Error("failed to persist interrupted execution recovery event")
		}
	}

	var rows []workflowTaskRow
	if err := s.db.Raw(`SELECT id, run_id, tool, target, ports, path, scheme, depends_on, status, attempts, max_attempts,
		cancel_requested, created_at FROM hex_workspace_workflow_tasks WHERE tenant_id = ? AND status = 'queued'`,
		s.tenantID).Scan(&rows).Error; err != nil {
		logrus.WithError(err).Error("failed to load recoverable HexBounty workflow tasks")
		return
	}
	for _, row := range rows {
		go s.runWorkflowTask(row.ID)
	}
	s.recoverAssessmentJobs()
}

func (s *HexWorkspaceService) recoverAssessmentJobs() {
	var jobs []struct {
		ID          string    `gorm:"column:id"`
		RunID       string    `gorm:"column:run_id"`
		OwnerUserID uint64    `gorm:"column:owner_user_id"`
		Status      string    `gorm:"column:status"`
		TaskIDs     []byte    `gorm:"column:task_ids"`
		UpdatedAt   time.Time `gorm:"column:updated_at"`
	}
	if err := s.db.Raw(`SELECT id, run_id, owner_user_id, status, task_ids, updated_at
		FROM hex_workspace_assessment_jobs WHERE tenant_id = ? AND status IN ('queued', 'running')`,
		s.tenantID).Scan(&jobs).Error; err != nil {
		logrus.WithError(err).Error("failed to load recoverable HexBounty assessment jobs")
		return
	}
	for _, job := range jobs {
		if job.Status == "running" {
			update := s.db.Exec(`UPDATE hex_workspace_assessment_jobs SET status='queued', updated_at=CURRENT_TIMESTAMP
				WHERE tenant_id=? AND id=? AND status='running'`,
				s.tenantID, job.ID)
			if update.Error != nil {
				logrus.WithError(update.Error).WithField("job_id", job.ID).Error("failed to requeue HexBounty assessment")
				continue
			}
			if update.RowsAffected == 0 {
				continue
			}
		}
		var taskIDs []string
		if err := json.Unmarshal(job.TaskIDs, &taskIDs); err != nil || len(taskIDs) == 0 {
			s.failAssessment(job.ID, "assessment task references are missing or invalid")
			continue
		}
		go s.completeAssessmentWhenReady(job.ID, job.RunID, job.OwnerUserID, taskIDs)
	}
}

func (s *HexWorkspaceService) finishWorkflowTask(id, status string, exitCode int, stdout, stderr string, durationMS int64) {
	taskError := stderr
	if status == "failed" && taskError == "" {
		taskError = fmt.Sprintf("execution exited with code %d", exitCode)
	}
	if err := s.db.Exec(`UPDATE hex_workspace_workflow_tasks SET status = CASE WHEN cancel_requested THEN 'cancelled' ELSE ? END,
		exit_code = ?, stdout = ?, stderr = ?, error = CASE
			WHEN cancel_requested THEN 'cancellation requested'
			WHEN ? = 'complete' THEN ''
			ELSE ? END,
		duration_ms = ?, completed_at = ? WHERE tenant_id = ? AND id = ?`,
		status, exitCode, stdout, stderr, status, taskError, durationMS, time.Now().UTC(), s.tenantID, id).Error; err != nil {
		logrus.WithError(err).WithField("task_id", id).Error("failed to persist HexBounty workflow task result")
	}
}

func (s *HexWorkspaceService) failWorkflowTaskWithResult(id string, result tools.AssessmentExecutionResult, cause error) {
	if err := s.db.Exec(`UPDATE hex_workspace_workflow_tasks SET
		status = CASE WHEN cancel_requested THEN 'cancelled' ELSE 'failed' END,
		exit_code = ?, stdout = ?, stderr = ?,
		error = CASE WHEN cancel_requested THEN 'cancellation requested' ELSE ? END,
		duration_ms = ?, completed_at = ? WHERE tenant_id = ? AND id = ?`,
		result.ExitCode, result.Stdout, result.Stderr, cause.Error(), result.Duration.Milliseconds(),
		time.Now().UTC(), s.tenantID, id).Error; err != nil {
		logrus.WithError(err).WithField("task_id", id).Error("failed to persist HexBounty workflow evidence failure")
	}
}

func workflowTaskCancelled(db *gorm.DB, tenantID, taskID string) bool {
	var cancelled bool
	if err := db.Raw(`SELECT cancel_requested FROM hex_workspace_workflow_tasks WHERE tenant_id = ? AND id = ?`,
		tenantID, taskID).Row().Scan(&cancelled); err != nil {
		logrus.WithError(err).WithField("task_id", taskID).Error("failed to read HexBounty workflow cancellation state")
		return true
	}
	return cancelled
}

func (s *HexWorkspaceService) persistWorkflowEvidence(taskID, runID, tool, target, output string) error {
	if strings.TrimSpace(output) == "" {
		return nil
	}
	var evidence []tools.AssessmentEvidence
	switch tool {
	case "nuclei", "httpx", "whatweb", "subfinder":
		parsed, err := tools.ParseAssessmentEvidence(tool, target, output)
		if err != nil {
			return fmt.Errorf("parse %s evidence: %w", tool, err)
		}
		evidence = parsed
	case "kali_id", "kali_whoami", "kali_uname", "kali_id_version", "kali_whoami_version", "kali_uname_version", "whoami", "uname", "nmap", "dig", "nslookup", "curl":
		evidence = []tools.AssessmentEvidence{{
			Tool: tool, Target: target, Data: map[string]any{"output": output},
		}}
	default:
		return fmt.Errorf("evidence persistence is not supported for %q", tool)
	}
	if strings.HasPrefix(tool, "kali_") {
		for i := range evidence {
			evidence[i].Data["executionLocation"] = "kali-host"
		}
	}
	if len(evidence) == 0 {
		return nil
	}
	return s.db.Transaction(func(tx *gorm.DB) error {
		for _, item := range evidence {
			data, err := json.Marshal(item.Data)
			if err != nil {
				return fmt.Errorf("encode %s evidence: %w", tool, err)
			}
			if err := tx.Exec(`INSERT INTO hex_workspace_workflow_evidence
				(tenant_id, run_id, task_id, tool, target, data) VALUES (?, ?, ?, ?, ?, ?)`,
				s.tenantID, runID, taskID, item.Tool, item.Target, string(data)).Error; err != nil {
				return fmt.Errorf("persist %s evidence: %w", tool, err)
			}
		}
		return nil
	})
}

func workflowTaskFromRow(row workflowTaskRow) workflowTask {
	var ports []int
	_ = json.Unmarshal(row.Ports, &ports)
	return workflowTask{ID: row.ID, ExecutionID: row.ExecutionID, IdempotencyKey: row.IdempotencyKey,
		RunID: row.RunID, Tool: row.Tool, Target: row.Target, Ports: ports, Path: row.Path, Scheme: row.Scheme, DependsOn: row.DependsOn,
		Status: row.Status, Attempts: row.Attempts, MaxAttempts: row.MaxAttempts, CancelRequested: row.CancelRequested,
		Stdout: row.Stdout, Stderr: row.Stderr, ExitCode: row.ExitCode, DurationMS: row.DurationMS, Error: row.Error,
		CreatedAt: row.CreatedAt, StartedAt: row.StartedAt, CompletedAt: row.CompletedAt}
}

func normalizedWorkflowScheme(tool, scheme string) string {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "http", "https":
		return strings.ToLower(strings.TrimSpace(scheme))
	}
	// The workflow tasks table enforces http/https for the persisted scheme column.
	// Non-web tools such as dig/nslookup never inspect this value, so we normalize
	// any missing/invalid scheme to https to satisfy the database contract safely.
	switch tool {
	case "curl", "httpx", "whatweb", "nuclei":
		return "https"
	default:
		return "https"
	}
}

func containsString(values []string, value string) bool {
	for _, item := range values {
		if item == value {
			return true
		}
	}
	return false
}
