package services

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gin-gonic/gin"
	"io"
	"net"
	"net/http"
	"hexbounty/pkg/server/response"
	"hexbounty/pkg/tools"
	"strings"
	"time"
)

func (s *HexWorkspaceService) labRunProgress(runID string, owner uint64, status, phase string) error {
	return s.db.Exec(`UPDATE hex_workspace_runs SET status=?,current_phase=?,updated_at=? WHERE tenant_id=? AND id=? AND user_id=? AND (status!='cancelled' OR ?='cancelled')`, status, phase, time.Now().UTC(), s.tenantID, runID, owner, status).Error
}

var errLabPersistence = errors.New("durable ledger unavailable; retained host evidence must be synchronized before retry")

type labDelegation struct {
	AlternativeRecovery bool    `json:"alternativeRecovery"`
	ScopeID             string  `json:"scopeId"`
	Mode                string  `json:"mode"`
	Status              string  `json:"status"`
	PlanID              string  `json:"planId"`
	Updated             float64 `json:"updatedAt"`
	Steps               []struct {
		ID string `json:"id"`
	} `json:"steps"`
}
type labEngineState struct {
	ActiveExecutions int            `json:"activeExecutions"`
	Automation       *labDelegation `json:"automation"`
	NextStart        float64        `json:"nextStartAt"`
	Scope            *struct {
		ID      string  `json:"scopeId"`
		Initial bool    `json:"initialAuthorization"`
		Expires float64 `json:"expiresAt"`
	} `json:"scope"`
	Budgets struct {
		PlansUsed       int `json:"plansUsed"`
		PlansLimit      int `json:"plansLimit"`
		OperationsUsed  int `json:"operationsUsed"`
		OperationsLimit int `json:"operationsLimit"`
	} `json:"budgets"`
	Capabilities []struct {
		Name           string `json:"name"`
		Available      bool   `json:"available"`
		ScopePermitted bool   `json:"scopePermitted"`
	} `json:"capabilities"`
	Operations []struct {
		ID      string   `json:"id"`
		Tool    string   `json:"tool"`
		Status  string   `json:"status"`
		Depends []string `json:"dependsOn"`
	} `json:"operations"`
}

func (s *HexWorkspaceService) ControlLabAssessment(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	var req struct {
		Action      string `json:"action"`
		PlanID      string `json:"planId"`
		Fingerprint string `json:"fingerprint"`
	}
	if err := strictLabJSON(c, &req); err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	if req.Action != "approve_plan" && req.Action != "pause" && req.Action != "resume" && req.Action != "cancel" {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("unsupported operator control"))
		return
	}
	raw, ok := s.labCall(c, "lab_assessment_control", map[string]any{"identity": who, "action": req.Action, "planId": req.PlanID, "fingerprint": req.Fingerprint}, "")
	if !ok {
		return
	}
	if req.Action == "approve_plan" || req.Action == "resume" {
		s.startLabDriver(c, run, who, raw)
	}
	if req.Action == "cancel" {
		_ = s.labRunProgress(run.ID, c.GetUint64("uid"), "cancelled", "analysis")
		s.cancelLabPlans(run.ID)
	}
	s.recordEvent(c.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "audit", Phase: "assessment", Severity: "INFO", Message: "Operator assessment control: " + req.Action, Payload: raw})
	response.Success(c, 200, raw)
}

func (s *HexWorkspaceService) LaunchLabOperation(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	raw, err := s.dispatchLab(c, run.ID, who, c.Param("operationID"))
	if err != nil {
		if errors.Is(err, errLabPersistence) {
			response.Error(c, response.ErrInternal, err)
		} else {
			response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		}
		return
	}
	response.Success(c, 200, raw)
}

func (s *HexWorkspaceService) dispatchLab(c *gin.Context, runID string, who map[string]any, oid string) (json.RawMessage, error) {
	if !s.workAllowsExecution(c.GetUint64("uid"), runID) {
		return nil, errors.New("Task paused or stopped by the operator")
	}
	if err := s.syncLabOperation(c, who, runID, oid); err != nil {
		return nil, errLabPersistence
	}
	if err := s.db.Exec(`UPDATE hex_workspace_lab_executions SET status='running',updated_at=CURRENT_TIMESTAMP WHERE tenant_id=? AND run_id=? AND owner_user_id=? AND operation_id=? AND status IN ('proposed','approved')`, s.tenantID, runID, c.GetUint64("uid"), oid).Error; err != nil {
		return nil, errLabPersistence
	}
	raw, err := tools.CallKaliLab(c.Request.Context(), "lab_dispatch", map[string]any{"identity": who, "operationId": oid}, oid)
	if err != nil {
		_ = s.syncLabOperation(c, who, runID, oid)
		return nil, err
	}
	if err = s.persistLabOperation(c, runID, raw); err != nil {
		return nil, errLabPersistence
	}
	var result struct {
		Replayed bool `json:"replayed"`
	}
	_ = json.Unmarshal(raw, &result)
	if !result.Replayed {
		s.recordEvent(c.GetUint64("uid"), runID, HexWorkspaceEvent{EventType: "execution", Phase: "assessment", Severity: "INFO", Message: "Authorized typed assessment operation completed.", Payload: raw})
	}
	return raw, nil
}

func (s *HexWorkspaceService) startLabDriver(source *gin.Context, run HexWorkspaceRun, who map[string]any, raw json.RawMessage) {
	if !s.workAllowsExecution(source.GetUint64("uid"), run.ID) {
		return
	}
	var delegation labDelegation
	if json.Unmarshal(raw, &delegation) != nil || delegation.Status != "running" || delegation.PlanID == "" {
		return
	}
	if err := s.labRunProgress(run.ID, source.GetUint64("uid"), "running", "recon"); err != nil {
		_, _ = tools.CallKaliLab(source.Request.Context(), "lab_assessment_control", map[string]any{"identity": who, "action": "pause", "planId": delegation.PlanID, "fingerprint": ""}, "")
		return
	}
	key := "lab-drive:" + run.ID + ":" + delegation.PlanID
	s.mu.Lock()
	if _, exists := s.executions[key]; exists {
		s.mu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	s.executions[key] = cancel
	s.mu.Unlock()
	base := source.Copy()
	base.Request = source.Request.Clone(ctx)
	go func() {
		defer cancel()
		defer func() { s.mu.Lock(); delete(s.executions, key); s.mu.Unlock() }()
		results := make(chan error, 4)
		active := map[string]bool{}
		finished := make(chan string, 4)
		control := func(action string) {
			if action == "fail" {
				_ = s.labRunProgress(run.ID, base.GetUint64("uid"), "failed", "analysis")
			}
			_, _ = tools.CallKaliLab(context.Background(), "lab_assessment_control", map[string]any{"identity": who, "action": action, "planId": delegation.PlanID, "fingerprint": ""}, "")
		}
		for ctx.Err() == nil {
			select {
			case err := <-results:
				if err != nil {
					control("fail")
					return
				}
			default:
			}
			for {
				select {
				case id := <-finished:
					delete(active, id)
				default:
					goto drained
				}
			}
		drained:
			raw, err := tools.CallKaliLab(ctx, "lab_status", map[string]any{"identity": who}, "")
			if err != nil {
				control("fail")
				return
			}
			var state labEngineState
			if json.Unmarshal(raw, &state) != nil || state.Automation == nil {
				return
			}
			status := state.Automation.Status
			if status == "cancelled" || status == "failed" {
				return
			}
			if status == "paused" || !s.workAllowsExecution(base.GetUint64("uid"), run.ID) {
				if len(active) == 0 {
					return
				}
				time.Sleep(100 * time.Millisecond)
				continue
			}
			if status != "running" {
				return
			}
			statuses := map[string]string{}
			dependencies := map[string][]string{}
			for _, op := range state.Operations {
				statuses[op.ID] = op.Status
				dependencies[op.ID] = op.Depends
			}

			all := true
			failure := ""
			for _, step := range state.Automation.Steps {
				value := statuses[step.ID]
				if value != "complete" {
					all = false
				}
				if value == "needs_review" || value == "interrupted" || value == "failed" || value == "blocked" || value == "cancelled" {
					failure = value
				}
			}
			if failure != "" {
				// Let claimed processes settle; never replan while a prior command is still active.
				if len(active) > 0 {
					time.Sleep(150 * time.Millisecond)
					continue
				}
				control("fail")
				if failure == "failed" && s.workAllowsExecution(base.GetUint64("uid"), run.ID) {
					if _, recoverErr := tools.CallKaliLab(ctx, "lab_assessment_control", map[string]any{"identity": who, "action": "recover_alternative", "planId": delegation.PlanID, "fingerprint": ""}, ""); recoverErr == nil {
						s.recordEvent(base.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "agent", Phase: "analysis", Severity: "WARN", Message: "A read-only tool failed with a retained execution receipt. The model is considering unattempted authorized alternatives; failed work remains visible in coverage."})
						if !s.advanceLabAssessment(base, run.ID, who, delegation.ScopeID) {
							s.recordEvent(base.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "agent", Phase: "analysis", Severity: "WARN", Message: "No unused authorized alternative or planning budget remains. Retained findings are partial; additional permission is not inferred."})
						}
					}
				}
				return
			}

			if all && len(active) == 0 {
				control("finish")
				if !s.advanceLabAssessment(base, run.ID, who, delegation.ScopeID) {
					s.generateLabDraft(base, run.ID)
				}
				return
			}
			if len(active) < 2 && state.ActiveExecutions < 2 && float64(time.Now().UnixNano())/1e9 >= state.NextStart {
				for _, step := range state.Automation.Steps {
					if active[step.ID] || statuses[step.ID] != "proposed" && statuses[step.ID] != "approved" {
						continue
					}
					ready := true
					for _, dep := range dependencies[step.ID] {
						if statuses[dep] != "complete" {
							ready = false
						}
					}
					if !ready {
						continue
					}
					active[step.ID] = true
					oid := step.ID
					go func() {
						job := base.Copy()
						job.Request = base.Request.Clone(ctx)
						_, err := s.dispatchLab(job, run.ID, who, oid)
						results <- err
						finished <- oid
					}()
					// One start per pass; host independently enforces global rate/concurrency.
					break
				}
			}
			select {
			case <-ctx.Done():
				control("fail")
				return
			case <-time.After(150 * time.Millisecond):
			}
		}
	}()
}

// Capture the existing report API's response without writing to a completed HTTP request.
type labReportResponse struct {
	header http.Header
	body   bytes.Buffer
	code   int
}

func (w *labReportResponse) Header() http.Header  { return w.header }
func (w *labReportResponse) WriteHeader(code int) { w.code = code }
func (w *labReportResponse) Write(data []byte) (int, error) {
	if w.code == 0 {
		w.code = 200
	}
	return w.body.Write(data)
}
func (s *HexWorkspaceService) generateLabDraft(source *gin.Context, runID string) {
	raw, err := tools.CallKaliLab(source.Request.Context(), "lab_status", map[string]any{"identity": map[string]any{"tenant": s.tenantID, "runId": runID, "ownerId": source.GetUint64("uid")}}, "")
	var state labEngineState
	if err != nil || json.Unmarshal(raw, &state) != nil || state.Automation == nil || state.Automation.Status != "complete" {
		return
	}
	writer := &labReportResponse{header: http.Header{}}
	c, _ := gin.CreateTestContext(writer)
	for k, v := range source.Keys {
		c.Set(k, v)
	}
	c.Params = gin.Params{{Key: "runID", Value: runID}}
	c.Request = source.Request.Clone(context.Background())
	c.Set("labDraft", true)
	s.ReportLabAssessment(c)
	message := "Evidence-backed draft report generated; hypotheses remain unverified."
	severity := "INFO"
	if writer.code != 200 && writer.code != 201 {
		message = "Execution complete; draft report needs operator retry after reviewing retained evidence."
		severity = "ERROR"
	}
	s.recordEvent(source.GetUint64("uid"), runID, HexWorkspaceEvent{EventType: "report", Phase: "reporting", Severity: severity, Message: message})
	if _, sessionErr := s.workSession(source.GetUint64("uid"), runID); sessionErr == nil {
		var coverage struct {
			Coverage struct {
				Completed int `json:"completed"`
				Pending   int `json:"pending"`
			} `json:"coverage"`
		}
		_ = json.Unmarshal(raw, &coverage)
		summary := fmt.Sprintf("%d approved tools completed; %d approved tools remain unattempted. %s Scanner indicators require validation; unauthorized phases were not performed.", coverage.Coverage.Completed, coverage.Coverage.Pending, message)
		s.workReply(source.GetUint64("uid"), runID, "coverage_"+state.Automation.PlanID, "coverage", summary, "complete")
	}

}
func (s *HexWorkspaceService) ReportLabDraft(c *gin.Context) {
	c.Set("labDraft", true)
	s.ReportLabAssessment(c)
}

func (s *HexWorkspaceService) TestLabModel(c *gin.Context) {
	var req struct{}
	if strictLabJSON(c, &req) != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("model test accepts no target or endpoint arguments"))
		return
	}
	started := time.Now()
	base, err := tools.AssessmentModelBaseURL()
	if err == nil {
		_, err = tools.ProposeAssessmentWithLimits(c.Request.Context(), base, "Select kali_id to test structured planning only; do not execute a command.", "No command execution is authorized by this test.", "localhost", tools.AssessmentModelProbeTimeout, 96, 4096, []string{"kali_id"})
	}
	if err != nil {
		response.Success(c, 200, gin.H{"available": false, "model": tools.AssessmentModelName(), "durationMs": time.Since(started).Milliseconds(), "error": "Bounded model test failed or model busy; no command was dispatched."})
		return
	}
	response.Success(c, 200, gin.H{"available": true, "model": tools.AssessmentModelName(), "durationMs": time.Since(started).Milliseconds(), "executionPerformed": false})
}

func resolveAuthorizedLabDomain(ctx context.Context, name string) (string, error) {
	if len(name) > 253 || len(name) < 3 || strings.ContainsAny(name, " /:@?#*\\\t\r\n") || !strings.Contains(name, ".") {
		return "", errors.New("exact authorized domain required")
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", errors.New("invalid domain label")
		}
		for _, char := range label {
			if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-') {
				return "", errors.New("invalid domain")
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, name)
	if err != nil {
		return "", errors.New("authorized domain DNS unavailable")
	}
	found := ""
	for _, address := range addresses {
		ip := address.IP.To4()
		if ip == nil {
			return "", errors.New("domain must pin to one IPv4 without AAAA")
		}
		value := ip.String()
		if found != "" && found != value {
			return "", errors.New("domain must pin to one IPv4")
		}
		found = value
	}
	if found == "" {
		return "", errors.New("no authorized IPv4 binding")
	}
	return found, nil
}

// Follow-up selection can only narrow the current operator scope. Attempted
// tools are excluded; a failed/uncertain step never reaches this path.
func labFollowupTools(state labEngineState, expectedScope string) []string {
	if state.Automation == nil || state.Automation.Mode != "AUTONOMOUS" || state.Automation.Status != "complete" || state.Scope == nil || !state.Scope.Initial || state.Scope.ID != expectedScope || state.Automation.ScopeID != expectedScope || state.Scope.Expires <= float64(time.Now().Unix()) || state.Budgets.PlansUsed >= state.Budgets.PlansLimit || state.Budgets.OperationsUsed >= state.Budgets.OperationsLimit {
		return nil
	}
	seen := map[string]bool{}
	for _, op := range state.Operations {
		if op.Status == "proposed" || op.Status == "approved" {
			continue
		}
		seen[op.Tool] = true
	}
	var names []string
	for _, cap := range state.Capabilities {
		if cap.Available && cap.ScopePermitted && !seen[cap.Name] {
			names = append(names, cap.Name)
		}
	}
	return names
}
func (s *HexWorkspaceService) advanceLabAssessment(source *gin.Context, runID string, who map[string]any, scopeID string) bool {
	if !s.workAllowsExecution(source.GetUint64("uid"), runID) {
		return false
	}
	raw, err := tools.CallKaliLab(source.Request.Context(), "lab_status", map[string]any{"identity": who}, "")
	if err != nil {
		return false
	}
	var state labEngineState
	if json.Unmarshal(raw, &state) != nil {
		return false
	}
	if state.Automation != nil && state.Automation.Status == "ready" && state.Automation.AlternativeRecovery {
		state.Automation.Status = "complete" // Eligibility only; durable host state remains ready with retained failure.
	}
	if len(labFollowupTools(state, scopeID)) == 0 {
		return false
	}
	maximum := min(4, state.Budgets.OperationsLimit-state.Budgets.OperationsUsed, len(labFollowupTools(state, scopeID)))
	objective := s.workInstruction(source.GetUint64("uid"), runID, "Review persisted observations and select only necessary unattempted permitted tools to complete the task. Do not repeat work; empty steps means stop. Never expand operator scope.")
	body, _ := json.Marshal(map[string]any{"objective": objective, "maxTasks": maximum, "mode": "automatic", "dependencyMode": "model"})
	writer := &labReportResponse{header: http.Header{}}
	c, _ := gin.CreateTestContext(writer)
	for key, value := range source.Keys {
		c.Set(key, value)
	}
	c.Set("labFollowupOnlyUnused", true)
	c.Set("labOnlyApprovedCapability", false)
	c.Params = gin.Params{{Key: "runID", Value: runID}}
	c.Request = source.Request.Clone(context.Background())
	c.Request.Body = io.NopCloser(bytes.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	s.PlanLabAssessment(c)
	return writer.code == 202
}

// Operator presets bind one exact action per tool. A repeated model step cannot
// create another dispatch merely by adding different dependency IDs. Preserve
// all dependency prerequisites while narrowing the redundant action.
func uniquePresetWorkflow(input tools.LabWorkflow, presets map[string]map[string]any) tools.LabWorkflow {
	output := input
	output.Steps = nil
	seen := map[string]int{}
	aliases := map[int][]int{}
	for i, step := range input.Steps {
		dependencies := []int{}
		add := func(index int) {
			for _, old := range dependencies {
				if old == index {
					return
				}
			}
			dependencies = append(dependencies, index)
		}
		for _, dependency := range step.DependsOn {
			for _, mapped := range aliases[dependency] {
				add(mapped)
			}
		}
		if _, fixed := presets[step.Tool]; fixed {
			if old, exists := seen[step.Tool]; exists {
				add(old)
				aliases[i] = dependencies
				continue
			}
		}
		step.DependsOn = dependencies
		aliases[i] = []int{len(output.Steps)}
		if _, fixed := presets[step.Tool]; fixed {
			seen[step.Tool] = len(output.Steps)
		}
		output.Steps = append(output.Steps, step)
	}
	return output
}
