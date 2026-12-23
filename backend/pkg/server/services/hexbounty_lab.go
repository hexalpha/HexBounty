package services

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"hexbounty/pkg/server/response"
	"hexbounty/pkg/tools"
)

func strictLabJSON(c *gin.Context, out any) error {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16384)
	d := json.NewDecoder(c.Request.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return errors.New("invalid structured lab request")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("expected one lab request")
	}
	return nil
}
func (s *HexWorkspaceService) labIdentity(c *gin.Context) (HexWorkspaceRun, map[string]any, bool) {
	run, ok := s.findRun(c)
	if !ok {
		return run, nil, false
	}
	return run, map[string]any{"tenant": s.tenantID, "runId": run.ID, "ownerId": c.GetUint64("uid")}, true
}
func (s *HexWorkspaceService) labCall(c *gin.Context, name string, args map[string]any, id string) (json.RawMessage, bool) {
	result, err := tools.CallKaliLab(c.Request.Context(), name, args, id)
	if err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return nil, false
	}
	return result, true
}
func (s *HexWorkspaceService) LabStatus(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	if oid := c.Param("operationID"); strings.HasPrefix(oid, "application-") || strings.HasPrefix(oid, "terminal-") {
		s.operatorEvidence(c, run.ID, who, oid)
		return
	}
	name := "lab_status"
	args := map[string]any{"identity": who}
	if oid := c.Param("operationID"); oid != "" {
		name = "lab_result"
		args["operationId"] = oid
	}
	result, ok := s.labCall(c, name, args, "")
	if ok {
		if name == "lab_status" {
			s.workProcessMessages(c.GetUint64("uid"), run.ID, result)
			var engine labEngineState
			if json.Unmarshal(result, &engine) == nil && engine.Automation != nil && engine.Automation.Status == "running" && float64(time.Now().UnixNano())/1e9-engine.Automation.Updated > 5 {
				key := "lab-drive:" + run.ID + ":" + engine.Automation.PlanID
				s.mu.Lock()
				_, running := s.executions[key]
				s.mu.Unlock()
				if !running {
					_, _ = tools.CallKaliLab(c.Request.Context(), "lab_assessment_control", map[string]any{"identity": who, "action": "pause", "planId": engine.Automation.PlanID, "fingerprint": ""}, "")
					refreshed, refreshErr := tools.CallKaliLab(c.Request.Context(), "lab_status", map[string]any{"identity": who}, "")
					if refreshErr != nil {
						response.Error(c, response.ErrInternal, errors.New("assessment recovery status unavailable"))
						return
					}
					result = refreshed
				}
			}
			if err := s.persistBrowserPreviews(c, run.ID, result); err != nil {
				response.Error(c, response.ErrInternal, errors.New("browser preview persistence unavailable"))
				return
			}
			if err := s.persistLabFindings(c, run.ID, result); err != nil {
				response.Error(c, response.ErrInternal, errors.New("finding persistence unavailable"))
				return
			}
		}
		if name == "lab_result" {
			if err := s.persistLabOperation(c, run.ID, result); err != nil {
				response.Error(c, response.ErrInternal, errors.New("evidence ledger unavailable"))
				return
			}
		}
		if name == "lab_status" {
			var object map[string]any
			if json.Unmarshal(result, &object) == nil {
				var report struct{ ID string }
				_ = s.db.Raw(`SELECT id FROM hex_workspace_reports WHERE tenant_id=? AND owner_user_id=? AND run_id=? AND deleted_at IS NULL ORDER BY created_at DESC LIMIT 1`, s.tenantID, c.GetUint64("uid"), run.ID).Scan(&report).Error
				if report.ID != "" {
					object["latestReportId"] = report.ID
				}
				result, _ = json.Marshal(object)
			}
		}
		response.Success(c, 200, result)
	}
}
func (s *HexWorkspaceService) RegisterLab(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	var scope struct {
		DNSAddresses                []string                  `json:"dnsAddresses,omitempty"`
		RequireReconnaissanceReport bool                      `json:"requireReconnaissanceReport,omitempty"`
		WebConfig                   *WebsiteConfiguration     `json:"webConfig,omitempty"`
		ExecutionMode               string                    `json:"executionMode,omitempty"`
		InitialAuthorization        bool                      `json:"initialAuthorization,omitempty"`
		Platform                    string                    `json:"platform"`
		Machine                     string                    `json:"machine"`
		TargetIP                    string                    `json:"targetIp"`
		Ports                       []int                     `json:"ports"`
		ExpiresAt                   *float64                  `json:"expiresAt,omitempty"`
		VPNInterface                string                    `json:"vpnInterface"`
		PermissionReference         string                    `json:"permissionReference"`
		AI                          *bool                     `json:"aiAuthorized,omitempty"`
		Assigned                    *bool                     `json:"assignmentConfirmed,omitempty"`
		Declaration                 string                    `json:"declaration,omitempty"`
		ProviderRulesConfirmed      *bool                     `json:"providerRulesConfirmed,omitempty"`
		StartsAt                    float64                   `json:"startsAt,omitempty"`
		Methods                     []string                  `json:"methods,omitempty"`
		Paths                       *[]string                 `json:"paths,omitempty"`
		MaxOperations               int                       `json:"maxOperations,omitempty"`
		TargetDomain                string                    `json:"targetDomain,omitempty"`
		DNSPort                     *int                      `json:"dnsPort,omitempty"`
		PassiveProxyPort            *int                      `json:"passiveProxyPort,omitempty"`
		TLSCAPem                    string                    `json:"tlsCaPem,omitempty"`
		ToolDefaults                map[string]map[string]any `json:"toolDefaults,omitempty"`
		PassiveSourcesConfirmed     bool                      `json:"passiveSourcesConfirmed,omitempty"`
	}
	if err := strictLabJSON(c, &scope); err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	excludedAssets := append([]string{}, run.ExcludedAssets...)
	if scope.WebConfig != nil {
		if err := scope.WebConfig.Validate(scope.TargetIP, scope.TargetDomain, scope.Ports); err != nil {
			response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
			return
		}
	}
	if scope.InitialAuthorization && scope.TargetIP == "" && scope.TargetDomain != "" {
		allowed := hexScopeContains(scope.TargetDomain, run.AllowedAssets)
		if !allowed || !run.AuthorizationConfirmed || run.Target != scope.TargetDomain || hexScopeContains(scope.TargetDomain, run.ExcludedAssets) {
			response.Error(c, response.ErrHexWorkspaceScopeRejected, errors.New("authorize the exact domain before resolution"))
			return
		}
		resolution, err := tools.CallKaliLab(c.Request.Context(), "lab_resolve", map[string]any{"identity": who, "domain": scope.TargetDomain, "platform": scope.Platform, "excludedAssets": excludedAssets}, "")
		var resolved struct {
			TargetIP     string   `json:"targetIp"`
			DNSAddresses []string `json:"dnsAddresses"`
		}
		if err == nil {
			err = json.Unmarshal(resolution, &resolved)
		}
		if err == nil && (resolved.TargetIP == "" || len(resolved.DNSAddresses) == 0) {
			err = errors.New("authorized domain DNS unavailable")
		}
		if err != nil {
			response.Error(c, response.ErrHexWorkspaceTargetUnavailable, err)
			return
		}
		scope.TargetIP = resolved.TargetIP
		scope.DNSAddresses = resolved.DNSAddresses
	}

	exact := hexScopeContains(scope.TargetIP, run.AllowedAssets)
	if scope.TargetDomain != "" && hexScopeContains(scope.TargetDomain, run.AllowedAssets) {
		exact = true
	}
	domainAllowed := scope.TargetDomain == "" || hexScopeContains(scope.TargetDomain, run.AllowedAssets)
	if !domainAllowed || !run.AuthorizationConfirmed || (run.Target != scope.TargetIP && (scope.TargetDomain == "" || run.Target != scope.TargetDomain)) || !exact || (hexScopeContains(scope.TargetIP, run.ExcludedAssets) || scope.TargetDomain != "" && hexScopeContains(scope.TargetDomain, run.ExcludedAssets)) {
		response.Error(c, response.ErrHexWorkspaceScopeRejected, errors.New("lab target must equal the explicitly authorized run IP"))
		return
	}
	scopeJSON, _ := json.Marshal(scope)
	var scopeArgs map[string]any
	_ = json.Unmarshal(scopeJSON, &scopeArgs)
	scopeArgs["excludedAssets"] = excludedAssets
	if scopeArgs["excludedAssets"] == nil {
		scopeArgs["excludedAssets"] = []string{}
	}
	if scope.Declaration != "" {
		scopeArgs["targetDomain"] = scope.TargetDomain
	}
	result, ok := s.labCall(c, "lab_register", map[string]any{"identity": who, "scope": scopeArgs}, "")
	if !ok {
		return
	}
	s.cancelLabPlans(run.ID)
	if scope.InitialAuthorization {
		_ = s.db.Exec(`UPDATE hex_workspace_runs SET status='queued',current_phase='intake',updated_at=? WHERE tenant_id=? AND id=? AND user_id=?`, time.Now().UTC(), s.tenantID, run.ID, c.GetUint64("uid")).Error
	}
	s.recordEvent(c.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "audit", Phase: "lab_scope", Severity: "INFO", Message: "Operator authorized an exact bounded scope; its selected mode governs reviewed tool execution.", Payload: result})
	response.Success(c, http.StatusCreated, result)
}
func (s *HexWorkspaceService) ProposeLabOperation(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	var proposal struct {
		Tool             string   `json:"tool"`
		ApprovalID       string   `json:"approvalId,omitempty"`
		BrowserActionIDs []string `json:"browserActionIds,omitempty"`
		ProfileID        string   `json:"profileId,omitempty"`
		Parameter        string   `json:"parameter,omitempty"`
		Ports            []int    `json:"ports,omitempty"`
		Port             int      `json:"port,omitempty"`
		Scheme           string   `json:"scheme,omitempty"`
		Mode             string   `json:"mode,omitempty"`
		TemplateID       string   `json:"templateId,omitempty"`
		DependsOn        []string `json:"dependsOn,omitempty"`
		Path             string   `json:"path,omitempty"`
		ReuseExisting    bool     `json:"reuseExisting,omitempty"`
		RetryOf          string   `json:"retryOf,omitempty"`
	}
	if err := strictLabJSON(c, &proposal); err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	result, ok := s.labCall(c, "lab_propose", map[string]any{"identity": who, "proposal": proposal}, "")
	if !ok {
		return
	}
	if err := s.persistLabOperation(c, run.ID, result); err != nil {
		response.Error(c, response.ErrInternal, errors.New("task ledger unavailable; no execution authorized"))
		return
	}
	s.recordEvent(c.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "audit", Phase: "lab_approval", Severity: "INFO", Message: "Lab command proposed; exact operator approval required.", Payload: result})
	response.Success(c, 201, result)
}
func (s *HexWorkspaceService) ApproveLabOperation(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	var req struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := strictLabJSON(c, &req); err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	result, ok := s.labCall(c, "lab_approve", map[string]any{"identity": who, "operationId": c.Param("operationID"), "fingerprint": req.Fingerprint}, "")
	if !ok {
		return
	}
	if err := s.syncLabOperation(c, who, run.ID, c.Param("operationID")); err != nil {
		response.Error(c, response.ErrInternal, errors.New("host state retained; ledger synchronization failed"))
		return
	}
	s.recordEvent(c.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "audit", Phase: "lab_approval", Severity: "INFO", Message: "Operator approved one exact expiring lab command.", Payload: result})
	response.Success(c, 200, result)
}
func (s *HexWorkspaceService) ExecuteLabOperation(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	if !s.workAllowsExecution(c.GetUint64("uid"), run.ID) {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("Task paused or stopped by the operator"))
		return
	}
	oid := c.Param("operationID")
	if err := s.syncLabOperation(c, who, run.ID, oid); err != nil {
		response.Error(c, response.ErrInternal, errors.New("execution blocked: durable application ledger unavailable"))
		return
	}
	if err := s.db.Exec(`UPDATE hex_workspace_lab_executions SET status='running',updated_at=CURRENT_TIMESTAMP WHERE tenant_id=? AND run_id=? AND owner_user_id=? AND operation_id=? AND status='approved'`, s.tenantID, run.ID, c.GetUint64("uid"), oid).Error; err != nil {
		response.Error(c, response.ErrInternal, errors.New("durable execution claim unavailable"))
		return
	}
	result, ok := s.labCall(c, "lab_execute", map[string]any{"identity": who, "operationId": oid}, oid)
	if !ok {
		return
	}
	if err := s.persistLabOperation(c, run.ID, result); err != nil {
		response.Error(c, response.ErrInternal, errors.New("host result retained but application ledger write failed; refresh evidence without redispatch"))
		return
	}
	var output struct {
		Replayed bool   `json:"replayed"`
		Status   string `json:"status"`
		Result   struct {
			Stdout string `json:"stdout"`
			Stderr string `json:"stderr"`
		} `json:"result"`
	}
	_ = json.Unmarshal(result, &output)
	if !output.Replayed {
		s.recordEvent(c.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "execution", Phase: "lab_execution", Severity: "INFO", Message: "Approved lab operation finished: " + output.Status, Stdout: sanitizeAgentToolOutput(output.Result.Stdout), Stderr: sanitizeAgentToolOutput(output.Result.Stderr), Payload: result})
	}
	response.Success(c, 200, result)
}
func (s *HexWorkspaceService) CancelLabOperation(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	result, ok := s.labCall(c, "lab_cancel", map[string]any{"identity": who, "operationId": c.Param("operationID")}, "")
	if !ok {
		return
	}
	if err := s.syncLabOperation(c, who, run.ID, c.Param("operationID")); err != nil {
		response.Error(c, response.ErrInternal, errors.New("host state retained; ledger synchronization failed"))
		return
	}
	s.recordEvent(c.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "audit", Phase: "lab_cancel", Severity: "INFO", Message: "Operator requested lab operation cancellation.", Payload: result})
	response.Success(c, 202, result)
}
func (s *HexWorkspaceService) PlanLabAssessment(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	if !s.workAllowsExecution(c.GetUint64("uid"), run.ID) {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("Task paused or stopped by the operator"))
		return
	}
	var req struct {
		Objective      string `json:"objective"`
		Mode           string `json:"mode"`
		MaxTasks       int    `json:"maxTasks"`
		DependencyMode string `json:"dependencyMode"`
	}
	if err := strictLabJSON(c, &req); err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	if req.DependencyMode == "" {
		req.DependencyMode = "sequential"
	}
	if req.DependencyMode != "sequential" && req.DependencyMode != "model" {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("unsupported dependency policy"))
		return
	}
	if req.MaxTasks == 0 {
		req.MaxTasks = 4
	}
	if req.Mode == "" {
		req.Mode = "semi-automatic"
	}
	if req.Mode != "manual" && req.Mode != "semi-automatic" && req.Mode != "automatic" || req.MaxTasks < 1 || req.MaxTasks > 4 {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("unsupported planning mode or task limit"))
		return
	}
	status, ok := s.labCall(c, "lab_status", map[string]any{"identity": who}, "")
	if !ok {
		return
	}
	var state struct {
		Automation *labDelegation `json:"automation"`
		Scope      *struct {
			Target           string                    `json:"targetIp"`
			Ports            []int                     `json:"ports"`
			Paths            []string                  `json:"paths"`
			DNSPort          *int                      `json:"dnsPort"`
			PassiveProxyPort *int                      `json:"passiveProxyPort"`
			ToolDefaults     map[string]map[string]any `json:"toolDefaults"`
			ExecutionMode    string                    `json:"executionMode"`
		} `json:"scope"`
		Capabilities []struct {
			Name           string `json:"name"`
			Available      bool   `json:"available"`
			ScopePermitted *bool  `json:"scopePermitted"`
		} `json:"capabilities"`
	}
	_ = json.Unmarshal(status, &state)
	if state.Scope == nil || len(state.Scope.Ports) == 0 {
		response.Error(c, response.ErrHexWorkspaceScopeRejected, errors.New("operator-registered scope is required before planning"))
		return
	}
	if state.Automation != nil && state.Automation.Status != "ready" && state.Automation.Status != "complete" {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("assessment is active, paused, awaiting approval or stopped; resume, finish or register fresh operator authorization before replanning"))
		return
	}
	reserved, ok := s.labCall(c, "lab_plan_begin", map[string]any{"identity": who}, "")
	if !ok {
		return
	}
	var reservation struct {
		ID string `json:"planId"`
	}
	_ = json.Unmarshal(reserved, &reservation)
	actor := c.GetUint64("uid")
	if state.Scope.ExecutionMode != "" {
		_ = s.labRunProgress(run.ID, actor, "running", "analysis")
	}
	jobContext, stop := context.WithTimeout(context.Background(), 240*time.Second)
	// Copy immutable request metadata; background work never writes HTTP output.
	workContext := c.Copy()
	workContext.Request = c.Request.Clone(jobContext)
	taskKey := "lab-plan:" + run.ID + ":" + reservation.ID
	s.mu.Lock()
	s.executions[taskKey] = stop
	s.mu.Unlock()
	go func() {
		defer stop()
		defer func() { s.mu.Lock(); delete(s.executions, taskKey); s.mu.Unlock() }()
		var available []string
		for _, cap := range state.Capabilities {
			if cap.Available && (cap.ScopePermitted == nil || *cap.ScopePermitted) {
				available = append(available, cap.Name)
			}
		}
		if workContext.GetBool("labOnlyApprovedCapability") {
			filtered := []string{}
			for _, name := range available {
				if name == "lab_privileged" {
					filtered = append(filtered, name)
				}
			}
			available = filtered
		}
		objective := sanitizeAgentToolOutput(req.Objective)
		// Only bounded observed context goes to the model; no credentials or full logs.
		var observed struct {
			ReconnaissanceReport struct {
				Required bool   `json:"required"`
				Status   string `json:"status"`
				Reason   string `json:"reason"`
			} `json:"reconnaissanceReport"`
			Operations []struct {
				Tool   string `json:"tool"`
				Status string `json:"status"`
				Result struct {
					Observations []map[string]any `json:"observations"`
				} `json:"result"`
			} `json:"operations"`
		}
		_ = json.Unmarshal(status, &observed)
		if workContext.GetBool("labFollowupOnlyUnused") || state.Scope.ExecutionMode != "" {
			attempted := map[string]bool{}
			for _, op := range observed.Operations {
				if op.Status == "proposed" || op.Status == "approved" {
					continue
				}
				attempted[op.Tool] = true
			}
			filtered := []string{}
			for _, name := range available {
				if !attempted[name] {
					filtered = append(filtered, name)
				}
			}
			available = filtered
		}
		if observed.ReconnaissanceReport.Required && observed.ReconnaissanceReport.Status != "ready" {
			filtered := []string{}
			for _, name := range available {
				if name == "lab_subfinder" {
					filtered = append(filtered, name)
				}
			}
			available = filtered
		}
		phase, eligible := phaseTools(available)
		if state.Scope.ExecutionMode != "" {
			available = eligible
		}
		_ = s.labRunProgress(run.ID, actor, "running", phase)
		s.recordEvent(actor, run.ID, HexWorkspaceEvent{EventType: "agent", Phase: phase, Severity: "INFO", Message: "Planning the next unfinished authorized assessment phase: " + phase, Payload: mustJSON(map[string]any{"eligibleTools": available})})
		// Compact facts instead of forwarding raw observations and verbose logs.
		var compact []map[string]any
		for _, op := range observed.Operations {
			kinds := []string{}
			for _, observation := range op.Result.Observations {
				if kind, ok := observation["kind"].(string); ok && len(kinds) < 3 {
					kinds = append(kinds, kind)
				}
			}
			compact = append(compact, map[string]any{"tool": op.Tool, "status": op.Status, "observedKinds": kinds})
		}
		if len(compact) > 4 {
			compact = compact[len(compact)-4:]
		}
		history, _ := json.Marshal(map[string]any{"recentResults": compact, "reconnaissanceCheckpoint": observed.ReconnaissanceReport, "phase": phase, "remainingPhaseTools": available})
		if len(history) > 1800 {
			history, _ = json.Marshal(map[string]any{"recentResults": compact, "reconnaissanceCheckpoint": observed.ReconnaissanceReport, "phase": phase, "remainingPhaseTools": available})
		}

		workflow, err := tools.ProposeLabWorkflow(jobContext, objective, state.Scope.Target, available, history, req.MaxTasks)
		if _, sessionErr := s.workSession(actor, run.ID); sessionErr == nil {
			s.workReply(actor, run.ID, "phase_"+reservation.ID, "phase", "Working on "+strings.ReplaceAll(phase, "_", " ")+". Eligible tools: "+strings.Join(available, ", ")+". Commands remain bound to the approved scope.", "complete")
		}
		planningAttempts := 1
		if len(available) > 0 && jobContext.Err() == nil && (err != nil || len(workflow.Steps) == 0) {
			planningAttempts++
			s.recordEvent(actor, run.ID, HexWorkspaceEvent{EventType: "agent", Phase: phase, Severity: "WARN", Message: "Retrying model planning once for unfinished authorized coverage; no command has been dispatched by this retry."})
			workflow, err = tools.ProposeLabWorkflow(jobContext, objective, state.Scope.Target, available, history, req.MaxTasks)
		}
		if err == nil {
			workflow = uniquePresetWorkflow(workflow, state.Scope.ToolDefaults)
		}
		// Ordering is an operator/controller policy, not inferred from prose.
		if err == nil && req.DependencyMode == "sequential" {
			for i := 1; i < len(workflow.Steps); i++ {
				found := false
				for _, dep := range workflow.Steps[i].DependsOn {
					if dep == i-1 {
						found = true
					}
				}
				if !found {
					workflow.Steps[i].DependsOn = append(workflow.Steps[i].DependsOn, i-1)
				}
			}
		}
		plan := tools.LabModelPlan{Action: "stop", Reason: workflow.Summary, PromptTokens: workflow.PromptTokens, OutputTokens: workflow.OutputTokens}
		if len(workflow.Steps) > 0 {
			plan.Action = "tool"
			plan.Tool = workflow.Steps[0].Tool
		}
		plan.Reason = sanitizeAgentToolOutput(plan.Reason)
		plan.Question = sanitizeAgentToolOutput(plan.Question)
		workflow.Summary = sanitizeAgentToolOutput(workflow.Summary)
		for i := range workflow.Steps {
			workflow.Steps[i].Reason = sanitizeAgentToolOutput(workflow.Steps[i].Reason)
		}
		data := map[string]any{"objective": objective, "plan": plan, "workflow": workflow, "mode": req.Mode, "dependencyMode": req.DependencyMode, "phase": phase, "planningAttempts": planningAttempts}
		if err == nil {
			var queuedIDs []string
			var queuedSteps []json.RawMessage
			for _, step := range workflow.Steps {
				if jobContext.Err() != nil {
					data["proposalError"] = "Planning cancelled; no execution authorized."
					break
				}
				proposal := map[string]any{"tool": step.Tool, "reuseExisting": true}
				if step.Tool == "lab_curl" && len(state.Scope.Paths) > 0 {
					proposal["path"] = state.Scope.Paths[0]
				}
				if step.Tool == "lab_nmap" || step.Tool == "lab_naabu" {
					proposal["ports"] = state.Scope.Ports
					if step.Port != nil {
						proposal["ports"] = []int{*step.Port}
					}
				} else {
					proposal["port"] = state.Scope.Ports[0]
					if step.Tool == "lab_dig" && state.Scope.DNSPort != nil {
						proposal["port"] = *state.Scope.DNSPort
					}
					if step.Port != nil {
						proposal["port"] = *step.Port
					}
					if step.Tool == "lab_subfinder" {
						delete(proposal, "port")
					}
					if step.Tool != "lab_subfinder" && step.Tool != "lab_openssl" && step.Tool != "lab_dig" && step.Tool != "lab_whois" {
						scheme := "http"
						if state.Scope.Ports[0] == 443 {
							scheme = "https"
						}
						proposal["scheme"] = scheme
					}
				}
				if step.Scheme != "" {
					proposal["scheme"] = step.Scheme
				}
				if step.Path != "" {
					proposal["path"] = step.Path
				}
				if preset, ok := state.Scope.ToolDefaults[step.Tool]; ok {
					proposal = map[string]any{"tool": step.Tool, "reuseExisting": true}
					for key, value := range preset {
						proposal[key] = value
					}
				}
				var dependencies []string
				for _, dep := range step.DependsOn {
					dependencies = append(dependencies, queuedIDs[dep])
				}
				if len(dependencies) > 0 {
					proposal["dependsOn"] = dependencies
				}
				queued, queueErr := tools.CallKaliLab(jobContext, "lab_propose", map[string]any{"identity": who, "proposal": proposal}, "")
				if queueErr != nil {
					data["proposalError"] = "Workflow stopped queuing at an unsupported or over-budget step; inspect pending tasks. No execution was authorized."
					break
				}
				var op struct {
					ID string `json:"id"`
				}
				_ = json.Unmarshal(queued, &op)
				if op.ID == "" {
					data["proposalError"] = "Invalid task response; review pending tasks."
					break
				}
				if persistErr := s.persistLabOperation(workContext, run.ID, queued); persistErr != nil {
					data["proposalError"] = "Task ledger unavailable; host proposal retained without execution authorization."
					break
				}
				queuedIDs = append(queuedIDs, op.ID)
				queuedSteps = append(queuedSteps, queued)
			}
			data["proposals"] = queuedSteps
			if len(queuedSteps) > 0 {
				data["proposal"] = queuedSteps[0]
			}
		}
		outcome := "complete"
		if err != nil {
			outcome = "failed"
			data["error"] = "Bounded local model planning failed; no operation was authorized. " + sanitizeAgentToolOutput(err.Error())
		}
		// Persist reservation outcome even if the requesting browser disconnects.
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, persistErr := tools.CallKaliLab(cleanup, "lab_plan_finish", map[string]any{"identity": who, "planId": reservation.ID, "data": data, "status": outcome}, "")
		if persistErr != nil {
			s.recordEvent(actor, run.ID, HexWorkspaceEvent{EventType: "audit", Phase: "lab_plan", Severity: "ERROR", Message: "Plan outcome could not be synchronized; host reservation remains recoverable."})
			return
		}
		s.recordEvent(actor, run.ID, HexWorkspaceEvent{EventType: "agent", Phase: "lab_plan", Severity: "INFO", Message: "Heretic lab plan recorded; model output grants no authorization.", Payload: mustJSON(data)})
		if err == nil && s.workAllowsExecution(actor, run.ID) && state.Scope.ExecutionMode != "" && state.Scope.ExecutionMode != "MANUAL" && len(workflow.Steps) > 0 {
			bound, bindErr := tools.CallKaliLab(cleanup, "lab_assessment_control", map[string]any{"identity": who, "action": "bind_plan", "planId": reservation.ID, "fingerprint": ""}, "")
			if bindErr == nil && state.Scope.ExecutionMode == "ASSISTED" {
				_ = s.labRunProgress(run.ID, actor, "awaiting-approval", "approval")
			}
			if bindErr == nil && state.Scope.ExecutionMode == "AUTONOMOUS" {
				s.startLabDriver(workContext, run, who, bound)
			}
			if bindErr != nil {
				s.recordEvent(actor, run.ID, HexWorkspaceEvent{EventType: "audit", Phase: "assessment", Severity: "ERROR", Message: "Plan binding failed; no delegated execution started."})
			}
		}

		if err == nil && len(workflow.Steps) == 0 && len(available) > 0 {
			s.recordEvent(actor, run.ID, HexWorkspaceEvent{EventType: "agent", Phase: phase, Severity: "WARN", Message: "The model proposed no further action. Approved coverage remains incomplete; inspect the coverage summary before treating this assessment as finished.", Payload: mustJSON(map[string]any{"remainingTools": available})})
		}
		if workContext.GetBool("labFollowupOnlyUnused") && (err != nil || len(workflow.Steps) == 0) {
			s.generateLabDraft(workContext, run.ID)
		}
		if err != nil || data["proposalError"] != nil {
			_ = s.labRunProgress(run.ID, actor, "failed", "analysis")
			return
		}

	}()
	response.Success(c, 202, map[string]any{"planId": reservation.ID, "status": "running"})
}
func (s *HexWorkspaceService) VerifyLabObservation(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	result, ok := s.labCall(c, "lab_verify", map[string]any{"identity": who, "operationId": c.Param("operationID")}, "")
	if !ok {
		return
	}
	if err := s.syncLabOperation(c, who, run.ID, c.Param("operationID")); err != nil {
		response.Error(c, response.ErrInternal, errors.New("host state retained; ledger synchronization failed"))
		return
	}
	s.recordEvent(c.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "audit", Phase: "lab_verification", Severity: "INFO", Message: "Operator verified an evidence-backed observation; no vulnerability is automatically asserted.", Payload: result})
	response.Success(c, 200, result)
}

// Report generation uses only persisted, verified observations and the existing
// report API's validation, ownership and audit path. It never invents findings.
func (s *HexWorkspaceService) ReportLabAssessment(c *gin.Context) {
	draft := c.GetBool("labDraft")
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	state, ok := s.labCall(c, "lab_status", map[string]any{"identity": who}, "")
	if !ok {
		return
	}
	var website struct {
		Web        json.RawMessage `json:"web"`
		Coverage   json.RawMessage `json:"coverage"`
		Operations []struct {
			Tool   string `json:"tool"`
			Status string `json:"status"`
			Result struct {
				EvidenceID string `json:"evidenceId"`
				Checksum   string `json:"evidenceChecksum"`
			} `json:"result"`
		} `json:"operations"`
	}
	_ = json.Unmarshal(state, &website)
	var webActivity struct {
		Requests  []json.RawMessage `json:"requests"`
		Artifacts []json.RawMessage `json:"artifacts"`
	}
	_ = json.Unmarshal(website.Web, &webActivity)
	if len(webActivity.Requests) > 0 || len(webActivity.Artifacts) > 0 {
		var snapshot map[string]any
		_ = json.Unmarshal(website.Web, &snapshot)
		snapshot["assessmentCoverage"] = website.Coverage
		snapshot["toolExecutions"] = website.Operations
		webReport, _ := json.Marshal(snapshot)
		s.reportWebsite(c, run, webReport)
		return
	}
	var data struct {
		Operations []struct {
			ID        string `json:"id"`
			Tool      string `json:"tool"`
			Status    string `json:"status"`
			Verified  bool   `json:"verified"`
			Integrity *bool  `json:"evidenceIntegrityValid"`
			Review    *struct {
				Disposition string `json:"disposition"`
				Severity    string `json:"severity"`
				Confidence  string `json:"confidence"`
				Note        string `json:"note"`
			} `json:"review"`
			Result struct {
				EvidenceID   string           `json:"evidenceId"`
				SHA          string           `json:"sha256"`
				Observations []map[string]any `json:"observations"`
			} `json:"result"`
		} `json:"operations"`
	}
	_ = json.Unmarshal(state, &data)
	var analyzed struct {
		Analysis struct {
			Findings []struct {
				ID          string   `json:"id"`
				Disposition string   `json:"disposition"`
				Severity    string   `json:"severity"`
				Confidence  string   `json:"confidence"`
				EvidenceIDs []string `json:"evidenceIds"`
			} `json:"findings"`
		} `json:"analysis"`
	}
	_ = json.Unmarshal(state, &analyzed)
	if err := s.persistLabFindings(c, run.ID, state); err != nil {
		response.Error(c, response.ErrInternal, errors.New("finding persistence unavailable"))
		return
	}
	confirmedEvidence := map[string]bool{}
	classifications := map[string]string{}
	for _, finding := range analyzed.Analysis.Findings {
		classifications[finding.ID] = finding.Disposition
		if finding.Disposition == "confirmed_observation" {
			for _, id := range finding.EvidenceIDs {
				confirmedEvidence[id] = true
			}
		}
	}
	var evidence, lines []string
	for _, finding := range analyzed.Analysis.Findings {
		if finding.Disposition == "confirmed_observation" {
			details, _ := json.Marshal(finding)
			lines = append(lines, "Manual finding classification: "+string(details))
		}
	}
	seenObservations := map[string]bool{}
	for _, op := range data.Operations {
		operatorVerified := op.Verified && (op.Review == nil || op.Review.Disposition == "confirmed_observation")
		if op.Integrity != nil && !*op.Integrity {
			continue
		}
		if (op.Status != "complete" && op.Status != "failed" && op.Status != "blocked") || op.Result.EvidenceID == "" || (!draft && !operatorVerified && !confirmedEvidence[op.Result.EvidenceID]) {
			continue
		}
		included := false
		for _, obs := range op.Result.Observations {
			correlationID, _ := obs["correlationId"].(string)
			disposition := classifications["finding:"+correlationID]
			if disposition == "false_positive" || !draft && !operatorVerified && disposition != "confirmed_observation" {
				continue
			}
			body, _ := json.Marshal(obs)
			correlation := string(body)
			if !seenObservations[correlation] {
				prefix := ""
				if draft && !operatorVerified {
					prefix = "Unreviewed observation/hypothesis: "
				}
				lines = append(lines, prefix+op.Tool+":"+correlation)
				seenObservations[correlation] = true
			}
			included = true
		}
		if included {
			evidence = append(evidence, op.Result.EvidenceID+" sha256:"+op.Result.SHA)
			if op.Review != nil {
				reviewJSON, _ := json.Marshal(op.Review)
				lines = append(lines, "Operator review: "+string(reviewJSON))
			}
		}
	}
	if len(evidence) == 0 {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("verified persisted lab observations are required"))
		return
	}
	summary := strings.Join(lines, "\n")
	if draft {
		summary = "DRAFT: Evidence-backed observations and hypotheses pending analyst review. No confirmed vulnerability is asserted.\n" + summary
	}
	if len(summary) > 8000 {
		summary = summary[:8000] + "\nAdditional verified observations are retained in the linked evidence."
	}
	body, _ := json.Marshal(map[string]any{"runId": run.ID, "title": "Authorized lab observations", "severity": "info", "asset": run.Target, "impact": "Evidence-backed service observations only. No exploitable vulnerability is asserted.", "reproductionSummary": summary, "evidence": evidence, "remediation": "Review observations and obtain separate permission for any intrusive validation.", "references": []string{}})
	c.Request.Body = io.NopCloser(strings.NewReader(string(body)))
	c.Request.Header.Set("Content-Type", "application/json")

	// Hash the potentially long evidence set into the existing bounded key field.
	c.Request.Header.Set("Idempotency-Key", "lab-report-"+hexReportHash(string(body)))
	s.CreateReport(c)
	if c.Writer.Status() == 200 || c.Writer.Status() == 201 {
		if err := s.db.Exec(`UPDATE hex_workspace_runs SET status='complete',current_phase='reporting',updated_at=? WHERE tenant_id=? AND id=? AND user_id=? AND current_phase IN ('intake','approval','analysis','recon','reporting')`, time.Now().UTC(), s.tenantID, run.ID, c.GetUint64("uid")).Error; err != nil {
			s.recordEvent(c.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "audit", Phase: "reporting", Severity: "ERROR", Message: "Report persisted; assessment summary state needs review."})
		}
	}
}

func (s *HexWorkspaceService) ReviewLabObservation(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	var req struct {
		Disposition string `json:"disposition"`
		Severity    string `json:"severity"`
		Confidence  string `json:"confidence"`
		Note        string `json:"note"`
	}
	if err := strictLabJSON(c, &req); err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	result, ok := s.labCall(c, "lab_review", map[string]any{"identity": who, "operationId": c.Param("operationID"), "disposition": req.Disposition, "severity": req.Severity, "confidence": req.Confidence, "note": req.Note}, "")
	if !ok {
		return
	}
	if err := s.syncLabOperation(c, who, run.ID, c.Param("operationID")); err != nil {
		response.Error(c, response.ErrInternal, errors.New("host state retained; ledger synchronization failed"))
		return
	}
	s.recordEvent(c.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "audit", Phase: "finding_review", Severity: "INFO", Message: "Operator reviewed persisted evidence; AI speculation is not a confirmed vulnerability.", Payload: result})
	response.Success(c, 200, result)
}

func (s *HexWorkspaceService) CancelLabPlan(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	pid := c.Param("planID")
	// The host checks plan ownership even if no local goroutine survived restart.
	result, ok := s.labCall(c, "lab_plan_finish", map[string]any{"identity": who, "planId": pid, "data": map[string]any{"cancelled": true}, "status": "failed"}, "")
	if !ok {
		return
	}
	key := "lab-plan:" + run.ID + ":" + pid
	s.mu.Lock()
	stop := s.executions[key]
	s.mu.Unlock()
	if stop != nil {
		stop()
	}
	s.recordEvent(c.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "audit", Phase: "lab_plan_cancel", Severity: "INFO", Message: "Operator cancelled planning; pending commands still require explicit approval.", Payload: result})
	response.Success(c, 202, result)
}

// Revoking a lease also releases this run's model work; it grants no retry.
func (s *HexWorkspaceService) cancelLabPlans(runID string) int {
	var stops []context.CancelFunc
	s.mu.Lock()
	for key, stop := range s.executions {
		if strings.HasPrefix(key, "lab-plan:"+runID+":") || strings.HasPrefix(key, "lab-drive:"+runID+":") {
			stops = append(stops, stop)
		}
	}
	s.mu.Unlock()
	for _, stop := range stops {
		stop()
	}
	return len(stops)
}

func (s *HexWorkspaceService) RevokeLabScope(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	var req struct {
		ScopeID string `json:"scopeId"`
	}
	if err := strictLabJSON(c, &req); err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	result, ok := s.labCall(c, "lab_revoke", map[string]any{"identity": who, "scopeId": req.ScopeID}, "")
	if !ok {
		return
	}
	s.cancelLabPlans(run.ID)
	var pending []struct{ OperationID string }
	if err := s.db.Raw(`SELECT operation_id FROM hex_workspace_lab_executions WHERE tenant_id=? AND run_id=? AND owner_user_id=? AND status IN ('proposed','approved','running')`, s.tenantID, run.ID, c.GetUint64("uid")).Scan(&pending).Error; err == nil {
		for _, op := range pending {
			_ = s.syncLabOperation(c, who, run.ID, op.OperationID)
		}
	}
	_ = s.db.Exec(`UPDATE hex_workspace_runs SET status='cancelled',current_phase='scope-revoked',updated_at=? WHERE tenant_id=? AND id=? AND user_id=? AND status IN ('queued','running','awaiting-approval')`, time.Now().UTC(), s.tenantID, run.ID, c.GetUint64("uid")).Error
	s.recordEvent(c.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "audit", Phase: "lab_scope_revoked", Severity: "INFO", Message: "Operator revoked the exact lease; pending and active commands are cancelled.", Payload: result})
	response.Success(c, 200, result)
}

func (s *HexWorkspaceService) ReviewLabFinding(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	var req struct {
		FindingID   string `json:"findingId"`
		Disposition string `json:"disposition"`
		Severity    string `json:"severity"`
		Confidence  string `json:"confidence"`
		Note        string `json:"note"`
	}
	if err := strictLabJSON(c, &req); err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	result, ok := s.labCall(c, "lab_review_finding", map[string]any{"identity": who, "findingId": req.FindingID, "disposition": req.Disposition, "severity": req.Severity, "confidence": req.Confidence, "note": req.Note}, "")
	if !ok {
		return
	}
	status, err := tools.CallKaliLab(c.Request.Context(), "lab_status", map[string]any{"identity": who}, "")
	if err != nil || s.persistLabFindings(c, run.ID, status) != nil {
		response.Error(c, response.ErrInternal, errors.New("review retained on host; application finding synchronization failed"))
		return
	}
	s.recordEvent(c.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "audit", Phase: "finding_review", Severity: "INFO", Message: "Operator classified an evidence-correlated finding; no AI hypothesis was confirmed automatically.", Payload: result})
	response.Success(c, 200, result)
}

// Recovery is operator-only; this route can never dispatch a tool or approve a retry.
func (s *HexWorkspaceService) RecoverLabOperation(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	var req struct {
		Action string `json:"action"`
		Note   string `json:"note"`
	}
	if err := strictLabJSON(c, &req); err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	if (req.Action != "inspect" && req.Action != "close_unknown") || len(req.Note) < 8 || len(req.Note) > 1000 {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("explicit recovery action and rationale required"))
		return
	}
	result, ok := s.labCall(c, "lab_recover", map[string]any{"identity": who, "operationId": c.Param("operationID"), "action": req.Action, "note": req.Note}, "")
	if !ok {
		return
	}
	if err := s.syncLabOperation(c, who, run.ID, c.Param("operationID")); err != nil {
		response.Error(c, response.ErrInternal, errors.New("host review retained; ledger synchronization failed"))
		return
	}
	s.recordEvent(c.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "audit", Phase: "lab_recovery", Severity: "INFO", Message: "Operator reconciled interrupted execution; outcome remains unknown and no command was dispatched.", Payload: result})
	response.Success(c, 200, result)
}
