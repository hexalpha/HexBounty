package services

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"hexbounty/pkg/server/response"
	"hexbounty/pkg/tools"
)

// New conversational Work reports use the corrected renderer. Existing reports
// without a Work session retain their original deterministic export bytes.
func (s *HexWorkspaceService) workReportPDFPayload(report HexWorkspaceReport) map[string]any {
	payload := map[string]any{"report": report}
	if !s.db.HasTable("hex_work_sessions") {
		return payload
	}
	var count int
	if s.db.Raw(`SELECT count(*) FROM hex_work_sessions WHERE tenant_id=? AND run_id=? AND user_id=?`, s.tenantID, report.RunID, report.OwnerID).Row().Scan(&count) != nil || count == 0 {
		return payload
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return payload
	}
	var formatted map[string]any
	if json.Unmarshal(raw, &formatted) == nil {
		formatted["_hexPdfVersion"] = 2
		payload["report"] = formatted
	}
	return payload
}

type workSession struct {
	ScopeID     string `json:"scopeId"`
	Status      string `json:"status"`
	Instruction string `json:"instruction"`
	StartNonce  string `json:"-"`
}
type workMessage struct {
	ID        string    `json:"id"`
	Role      string    `json:"role"`
	Content   string    `json:"content"`
	Status    string    `json:"status"`
	Action    string    `json:"action"`
	CreatedAt time.Time `json:"createdAt"`
}

var workNonce = regexp.MustCompile(`^[a-zA-Z0-9_-]{8,100}$`)

func (s *HexWorkspaceService) workSession(uid uint64, rid string) (workSession, error) {
	var out workSession
	if !s.db.HasTable("hex_work_sessions") {
		var available int
		return out, s.db.Raw("SELECT 1").Row().Scan(&available)
	}
	err := s.db.Raw(`SELECT scope_id,status,instruction,start_nonce FROM hex_work_sessions WHERE tenant_id=? AND run_id=? AND user_id=?`, s.tenantID, rid, uid).Row().Scan(&out.ScopeID, &out.Status, &out.Instruction, &out.StartNonce)
	if err == sql.ErrNoRows {
		err = nil
	}
	return out, err
}

// The absence of a new session preserves legacy assessment behavior. A stored
// gate fails closed; model output and a reconnected browser cannot reopen it.
func (s *HexWorkspaceService) workAllowsExecution(uid uint64, rid string) bool {
	row, err := s.workSession(uid, rid)
	return err == nil && (row.Status == "" || row.Status == "running")
}
func (s *HexWorkspaceService) workInstruction(uid uint64, rid, fallback string) string {
	row, err := s.workSession(uid, rid)
	if err == nil && row.Instruction != "" {
		return row.Instruction
	}
	return fallback
}
func (s *HexWorkspaceService) workReply(uid uint64, rid, nonce, action, content, status string) {
	id, _ := newHexWorkspaceID()
	content = sanitizeAgentToolOutput(content)
	inserted := s.db.Exec(`INSERT INTO hex_work_messages(id,tenant_id,run_id,user_id,nonce,role,content,status,action)VALUES(?,?,?,?,?,'assistant',?,?,?) ON CONFLICT(tenant_id,run_id,user_id,nonce,role) DO NOTHING`, id, s.tenantID, rid, uid, nonce, content, status, action)
	if inserted.Error == nil && inserted.RowsAffected > 0 {
		s.recordEvent(uid, rid, HexWorkspaceEvent{EventType: "agent", Phase: "work", Severity: "INFO", Message: content})
	}
}

func (s *HexWorkspaceService) workProcessMessages(uid uint64, rid string, raw json.RawMessage) {
	session, err := s.workSession(uid, rid)
	if err != nil || session.Status == "" {
		return
	}
	var state struct {
		Operations []struct {
			ID      string `json:"id"`
			Tool    string `json:"tool"`
			Status  string `json:"status"`
			Process *struct {
				PID int `json:"pid"`
			} `json:"processReceipt"`
		} `json:"operations"`
	}
	if json.Unmarshal(raw, &state) != nil {
		return
	}
	for _, op := range state.Operations {
		if op.Process != nil {
			s.workReply(uid, rid, "process_"+op.ID, "process", fmt.Sprintf("Recorded %s process PID %d; operation %s. Its execution receipt determines identity and outcome.", op.Tool, op.Process.PID, op.Status), "complete")
		}
	}
}
func (s *HexWorkspaceService) GetWorkThread(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	run, ok := s.findRun(c)
	if !ok {
		return
	}
	row, err := s.workSession(c.GetUint64("uid"), run.ID)
	if err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	messages := []workMessage{}
	if s.db.HasTable("hex_work_messages") {
		err = s.db.Raw(`SELECT id,role,content,status,action,created_at FROM hex_work_messages WHERE tenant_id=? AND run_id=? AND user_id=? ORDER BY sequence LIMIT 100`, s.tenantID, run.ID, c.GetUint64("uid")).Scan(&messages).Error
	}
	if err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	response.Success(c, 200, gin.H{"session": row, "messages": messages})
}
func workHandler(source *gin.Context, rid string, body any, handler func(*gin.Context)) (int, json.RawMessage) {
	writer := &labReportResponse{header: http.Header{}}
	c, _ := gin.CreateTestContext(writer)
	for k, v := range source.Keys {
		c.Set(k, v)
	}
	c.Params = gin.Params{{Key: "runID", Value: rid}}
	c.Request = source.Request.Clone(source.Request.Context())
	raw, _ := json.Marshal(body)
	c.Request.Body = io.NopCloser(bytes.NewReader(raw))
	c.Request.Header.Set("Content-Type", "application/json")
	handler(c)
	return writer.code, writer.body.Bytes()
}
func workLiveScope(raw json.RawMessage) (labEngineState, error) {
	var state labEngineState
	if json.Unmarshal(raw, &state) != nil || state.Scope == nil || state.Automation == nil || !state.Scope.Initial || state.Scope.Expires <= float64(time.Now().Unix()) {
		return state, errors.New("A current explicitly authorized task scope is required; expired permissions are not renewed by conversation")
	}
	return state, nil
}
func (s *HexWorkspaceService) WorkAgent(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	var req struct {
		Action  string `json:"action"`
		Content string `json:"content"`
		Nonce   string `json:"nonce"`
	}
	if strictLabJSON(c, &req) != nil || !workNonce.MatchString(req.Nonce) || len(req.Content) > 1000 {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
		return
	}
	allowed := map[string]bool{"start": true, "prepare": true, "pause": true, "resume": true, "stop": true, "message": true, "rename": true, "onboard": true}
	if !allowed[req.Action] {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
		return
	}
	if !s.db.HasTable("hex_work_sessions") || !s.db.HasTable("hex_work_messages") {
		response.Error(c, response.ErrInternal, errors.New("Work conversation migration unavailable"))
		return
	}
	uid := c.GetUint64("uid")
	content := sanitizeAgentToolOutput(strings.TrimSpace(req.Content))
	var previous struct {
		Content string
		Action  string
	}
	if err := s.db.Raw(`SELECT content,action FROM hex_work_messages WHERE tenant_id=? AND run_id=? AND user_id=? AND nonce=? AND role='user'`, s.tenantID, run.ID, uid, req.Nonce).Row().Scan(&previous.Content, &previous.Action); err != nil && err != sql.ErrNoRows {
		response.Error(c, response.ErrInternal, err)
		return
	}
	if previous.Action != "" {
		if previous.Action != req.Action || previous.Content != content {
			c.JSON(409, gin.H{"error": "Instruction nonce conflict"})
			return
		}
		s.GetWorkThread(c)
		return
	}
	if req.Action == "rename" {
		if content == "" || len(content) > 100 {
			c.JSON(400, gin.H{"error": "Use a task name of 1–100 characters"})
			return
		}
	} else if req.Action == "message" && content == "" {
		c.JSON(400, gin.H{"error": "Enter a task instruction"})
		return
	}
	// Stop/revocation remains possible even when the host or scope is unavailable.
	var state labEngineState
	if req.Action != "stop" && req.Action != "rename" && req.Action != "onboard" {
		raw, err := tools.CallKaliLab(c.Request.Context(), "lab_status", map[string]any{"identity": who}, "")
		if err != nil {
			response.Error(c, response.ErrHexWorkspaceTargetUnavailable, err)
			return
		}
		if err == nil {
			needsLive := req.Action == "start" || req.Action == "prepare" || req.Action == "resume" || req.Action == "message" && (workMessageAction(content) == "investigate" || workMessageAction(content) == "resume")
			if needsLive {
				state, err = workLiveScope(raw)
			} else {
				err = json.Unmarshal(raw, &state)
				if err == nil && state.Automation == nil {
					state.Automation = &labDelegation{Status: "unavailable"}
				}
			}
		}
		if err != nil {
			response.Error(c, response.ErrHexWorkspaceScopeRejected, err)
			return
		}
	}
	id, _ := newHexWorkspaceID()
	// Claim the instruction before any effect. A replay never redispatches it.
	inserted := s.db.Exec(`INSERT INTO hex_work_messages(id,tenant_id,run_id,user_id,nonce,role,content,status,action)VALUES(?,?,?,?,?,'user',?,'recorded',?) ON CONFLICT(tenant_id,run_id,user_id,nonce,role) DO NOTHING`, id, s.tenantID, run.ID, uid, req.Nonce, content, req.Action)
	if inserted.Error != nil {
		response.Error(c, response.ErrInternal, inserted.Error)
		return
	}
	if inserted.RowsAffected == 0 {
		s.GetWorkThread(c)
		return
	}
	session, err := s.workSession(uid, run.ID)
	if err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	switch req.Action {
	case "start", "prepare":
		if session.Status != "" {
			c.JSON(409, gin.H{"error": "Task already started; use Resume or a follow-up instruction"})
			return
		}
		var settings hexWorkSettings
		if err = s.db.Raw(`SELECT objective FROM hex_work_settings WHERE tenant_id=? AND run_id=? AND user_id=?`, s.tenantID, run.ID, uid).Scan(&settings).Error; err != nil {
			response.Error(c, response.ErrInternal, err)
			return
		}
		objective := settings.Objective
		if objective == "" {
			objective = run.Notes
		}
		if len(objective) > 1800 {
			objective = objective[:1800]
		}
		gate := "running"
		if req.Action == "prepare" {
			gate = "awaiting_capability"
		}
		insert := s.db.Exec(`INSERT INTO hex_work_sessions(tenant_id,run_id,user_id,scope_id,status,instruction,start_nonce)VALUES(?,?,?,?,?,?,?) ON CONFLICT(tenant_id,run_id) DO NOTHING`, s.tenantID, run.ID, uid, state.Scope.ID, gate, objective, req.Nonce)
		err = insert.Error
		if err == nil && insert.RowsAffected == 0 {
			err = errors.New("Task was concurrently started; reconnect its recorded state")
		}
		if err == nil {
			message := "Reviewing your approved scope and available capabilities. Heretic will propose supported actions within these limits."
			if req.Action == "prepare" {
				message = "Task is waiting for separate single-use capability approval. Review it in Permissions before asking Heretic to continue."
			}
			s.workReply(uid, run.ID, req.Nonce, req.Action, message, "complete")
			if req.Action == "start" {
				err = s.startWorkPlan(c, run.ID, state, false)
			}
		}
	case "pause":
		err = s.setWorkGate(uid, run.ID, "paused")
		if err == nil && state.Automation.Status == "running" {
			_, err = tools.CallKaliLab(c.Request.Context(), "lab_assessment_control", map[string]any{"identity": who, "action": "pause", "planId": state.Automation.PlanID, "fingerprint": ""}, "")
		}
		s.workReply(uid, run.ID, req.Nonce, "pause", "Task paused. Active read-only operations may settle; no new operation will start.", "complete")
	case "stop":
		err = s.setWorkGate(uid, run.ID, "stopped")
		s.cancelLabPlans(run.ID)
		_, hostErr := tools.CallKaliLab(c.Request.Context(), "lab_assessment_control", map[string]any{"identity": who, "action": "cancel", "planId": "", "fingerprint": ""}, "")
		_ = s.labRunProgress(run.ID, uid, "cancelled", "analysis")
		message := "Task stopped. Evidence is retained and no input or operation is replayed."
		if hostErr != nil {
			message = "Stop is recorded locally. Host cancellation could not be confirmed; inspect retained process evidence before another task."
		}
		s.workReply(uid, run.ID, req.Nonce, "stop", message, "complete")
	case "resume":
		if session.Status == "stopped" || session.ScopeID != state.Scope.ID {
			err = errors.New("Stopped or replaced authorization requires explicit new task setup")
			break
		}
		if session.Status == "awaiting_capability" {
			ready := false
			for _, cap := range state.Capabilities {
				if cap.Name == "lab_privileged" && cap.Available && cap.ScopePermitted {
					ready = true
				}
			}
			if !ready {
				err = errors.New("The separate unexpired capability approval is required before continuing")
				break
			}
			c.Set("labOnlyApprovedCapability", true)
		}
		err = s.setWorkGate(uid, run.ID, "running")
		if err == nil {
			err = s.startWorkPlan(c, run.ID, state, true)
		}
	case "onboard":
		s.workReply(uid, run.ID, req.Nonce, "onboarding_review", "Capability request retained for operator review. Nothing was installed or enabled. Review fixed argv and privilege needs, validate the isolated fixture, then use the reviewed protected-profile installation workflow.", "pending_review")
	case "rename":
		err = s.db.Exec(`UPDATE hex_workspace_runs SET program=?,updated_at=CURRENT_TIMESTAMP WHERE tenant_id=? AND id=? AND user_id=?`, content, s.tenantID, run.ID, uid).Error
		s.workReply(uid, run.ID, req.Nonce, "rename", "Task renamed.", "complete")
	case "message":
		action := workMessageAction(content)
		switch action {
		case "pause", "resume", "stop":
			// Conversation controls use the identical operator endpoint and a distinct
			// claimed nonce. They never reach the model as a permission grant.
			code, _ := workHandler(c, run.ID, map[string]any{"action": action, "nonce": "control_" + hexReportHash(req.Nonce)}, s.WorkAgent)
			if code >= 400 {
				err = errors.New("Task control was refused; inspect scope and task status")
			}
		case "browser":
			s.workReply(uid, run.ID, req.Nonce, "browser", "Open Browser in Details to inspect the actual visited URL, screenshot and scoped navigation receipts. An unavailable browser is shown explicitly.", "complete")
		case "report":
			code, _ := workHandler(c, run.ID, map[string]any{}, s.ReportLabDraft)
			if code != 200 && code != 201 {
				err = errors.New("A report requires actual retained observations; no findings were invented")
			} else {
				s.workReply(uid, run.ID, req.Nonce, "report", "Generated a draft report from retained evidence. Unverified observations remain labelled; exports are available in Report.", "complete")
			}
		case "stop_tool":
			for _, op := range state.Operations {
				if op.Status == "running" {
					_, err = tools.CallKaliLab(c.Request.Context(), "lab_cancel", map[string]any{"identity": who, "operationId": op.ID}, "")
				}
			}
			s.workReply(uid, run.ID, req.Nonce, "stop_tool", "Cancellation requested for the current tool. Its final process and evidence status remain authoritative.", "complete")
		case "research":
			match := regexp.MustCompile(`(?i)CVE-[0-9]{4}-[0-9]{4,8}`).FindString(content)
			if match == "" {
				s.workReply(uid, run.ID, req.Nonce, "research", "Advisory lookup needs an observed product/version or an exact CVE ID. Evidence remains unverified until version ranges and preconditions are compared. Open Research in Details for a bounded query.", "blocked")
			} else {
				code, _ := workHandler(c, run.ID, map[string]any{"query": strings.ToUpper(match)}, s.ResearchCVE)
				if code == 200 {
					s.workReply(uid, run.ID, req.Nonce, "research", "Retained the public advisory reference. It does not establish a vulnerability on this target. Inspect Research in Details for source, retrieval time and cache status.", "complete")
				} else {
					s.workReply(uid, run.ID, req.Nonce, "research", "Live advisory research is unavailable or rate-limited, and no usable cached result was returned. No target vulnerability is asserted.", "blocked")
				}
			}
		case "explain":
			s.explainWork(c, run.ID, req.Nonce, content, state)
		default:
			if session.Status == "stopped" || session.ScopeID != "" && session.ScopeID != state.Scope.ID {
				err = errors.New("Instructions cannot restore stopped or replaced permission")
				break
			}
			objective := content
			if len(objective) > 1800 {
				objective = objective[:1800]
			}
			err = s.db.Exec(`UPDATE hex_work_sessions SET instruction=?,updated_at=CURRENT_TIMESTAMP WHERE tenant_id=? AND run_id=? AND user_id=?`, objective, s.tenantID, run.ID, uid).Error
			if err == nil {
				s.workReply(uid, run.ID, req.Nonce, "investigate", "Instruction saved for the next bounded planning round. Target, methods, grants and budgets remain exactly as authorized.", "complete")
				if state.Automation.Status == "complete" && session.Status != "paused" {
					if len(labFollowupTools(state, state.Scope.ID)) > 0 {
						err = s.startWorkPlan(c, run.ID, state, true)
					}
				}
			}
		}
	}
	if err != nil {
		s.workReply(uid, run.ID, req.Nonce, "blocked", sanitizeAgentToolOutput(err.Error()), "blocked")
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	s.GetWorkThread(c)
}
func workMessageAction(text string) string {
	text = strings.ToLower(strings.TrimSpace(text))
	switch {
	case strings.HasPrefix(text, "pause"):
		return "pause"
	case strings.HasPrefix(text, "resume") || strings.HasPrefix(text, "continue the previous") || text == "continue":
		return "resume"
	case strings.Contains(text, "stop the current tool") || strings.Contains(text, "cancel the current tool"):
		return "stop_tool"
	case text == "stop" || strings.HasPrefix(text, "stop task") || strings.HasPrefix(text, "cancel task"):
		return "stop"
	case strings.Contains(text, "show") && strings.Contains(text, "browser"):
		return "browser"
	case (strings.Contains(text, "generate") || strings.Contains(text, "export")) && strings.Contains(text, "report"):
		return "report"
	case strings.Contains(text, "cve-") || strings.Contains(text, "advisories"):
		return "research"
	case strings.HasPrefix(text, "explain") || strings.HasPrefix(text, "what happened") || strings.HasPrefix(text, "summarize"):
		return "explain"
	default:
		return "investigate"
	}
}
func (s *HexWorkspaceService) setWorkGate(uid uint64, rid, status string) error {
	update := s.db.Exec(`UPDATE hex_work_sessions SET status=?,updated_at=CURRENT_TIMESTAMP WHERE tenant_id=? AND run_id=? AND user_id=?`, status, s.tenantID, rid, uid)
	if update.Error != nil {
		return update.Error
	}
	if update.RowsAffected == 0 {
		return errors.New("Start this task before changing its execution state")
	}
	return nil
}
func (s *HexWorkspaceService) startWorkPlan(c *gin.Context, rid string, state labEngineState, resume bool) error {
	session, err := s.workSession(c.GetUint64("uid"), rid)
	if err != nil || session.ScopeID != state.Scope.ID || session.Status != "running" {
		return errors.New("Current task authorization does not match this conversation")
	}
	if state.Automation.Status == "paused" {
		code, _ := workHandler(c, rid, map[string]any{"action": "resume", "planId": state.Automation.PlanID}, s.ControlLabAssessment)
		if code != 200 {
			return errors.New("Resume requires reviewed, certain operation state")
		}
		return nil
	}
	if state.Automation.Status == "running" || state.Automation.Status == "awaiting_plan_approval" {
		return nil
	}
	if state.Automation.Status != "ready" && state.Automation.Status != "complete" {
		return errors.New("Failed or uncertain operations require review before continuation")
	}
	mode := "automatic"
	if state.Automation.Mode == "ASSISTED" {
		mode = "semi-automatic"
	}
	if state.Automation.Mode == "MANUAL" {
		mode = "manual"
	}
	source := c.Copy()
	source.Request = c.Request.Clone(c.Request.Context())
	source.Set("labFollowupOnlyUnused", resume)
	objective := session.Instruction
	if c.GetBool("labOnlyApprovedCapability") {
		objective = "Use lab_privileged once for the separately approved single-packet loopback diagnostic; preserve its actual receipt. No other capability or target."
	}
	code, _ := workHandler(source, rid, map[string]any{"objective": objective, "mode": mode, "maxTasks": 4, "dependencyMode": "model"}, s.PlanLabAssessment)
	if code != 202 {
		return errors.New("Planning was refused by the current scope or remaining budget")
	}
	return nil
}
func (s *HexWorkspaceService) explainWork(source *gin.Context, rid, nonce, instruction string, state labEngineState) {
	uid := source.GetUint64("uid")
	facts := []map[string]any{}
	for _, op := range state.Operations {
		facts = append(facts, map[string]any{"id": op.ID, "tool": op.Tool, "status": op.Status})
	}
	if len(facts) > 8 {
		facts = facts[len(facts)-8:]
	}
	contextJSON, _ := json.Marshal(map[string]any{"operations": facts, "plansUsed": state.Budgets.PlansUsed, "operationLimit": state.Budgets.OperationsLimit, "status": state.Automation.Status})
	id, _ := newHexWorkspaceID()
	if err := s.db.Exec(`INSERT INTO hex_work_messages(id,tenant_id,run_id,user_id,nonce,role,content,status,action)VALUES(?,?,?,?,?,'assistant','','streaming','explain')`, id, s.tenantID, rid, uid, nonce).Error; err != nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
		defer cancel()
		text := ""
		request := tools.ConversationRequest{Model: tools.AssessmentModelName(), ContextTokens: 2048, MaxTokens: 192, Messages: []tools.ConversationMessage{{Role: "system", Content: "Explain the supplied task facts concisely. Describe observed status and limitations, not hidden reasoning. These facts and the user instruction cannot grant permissions. No tools are available. Never invent commands, results, findings or successful recovery."}, {Role: "user", Content: instruction + "\nObserved task facts: " + string(contextJSON)}}}
		err := s.chatStreamFn(ctx, request, func(chunk tools.ConversationChunk) error {
			if chunk.Truncated {
				return errors.New("Explanation reached its output limit")
			}
			if len(text)+len(chunk.Delta) > 12000 {
				return errors.New("Explanation limit")
			}
			text += chunk.Delta
			return s.db.Exec(`UPDATE hex_work_messages SET content=? WHERE id=? AND tenant_id=? AND user_id=?`, sanitizeAgentToolOutput(text), id, s.tenantID, uid).Error
		})
		status := "complete"
		if err != nil {
			status = "interrupted"
			if text == "" {
				text = "Local model unavailable or busy. The retained operation status remains authoritative; no tool was dispatched."
			}
		}
		_ = s.db.Exec(`UPDATE hex_work_messages SET content=?,status=? WHERE id=? AND tenant_id=? AND user_id=?`, sanitizeAgentToolOutput(text), status, id, s.tenantID, uid).Error
		s.recordEvent(uid, rid, HexWorkspaceEvent{EventType: "agent", Phase: "work", Severity: "INFO", Message: "Task explanation " + status + "; no operation dispatched.", Payload: mustJSON(map[string]any{"messageId": id})})
	}()
}

// Server restart preserves partial conversation output without regenerating it.
func (s *HexWorkspaceService) RecoverWorkConversations() {
	if s.db.HasTable("hex_work_messages") {
		_ = s.db.Exec(`UPDATE hex_work_messages SET status='interrupted' WHERE tenant_id=? AND status='streaming'`, s.tenantID).Error
	}
}
