package services

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gin-gonic/gin"
	"github.com/jinzhu/gorm"
	"io"
	"net/http"
	"net/url"
	"hexbounty/pkg/server/response"
	"hexbounty/pkg/tools"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed web_lab_catalogue.json
var websiteLabCatalogue json.RawMessage

func (s *HexWorkspaceService) WebsiteCatalogue(c *gin.Context) {
	response.Success(c, 200, websiteLabCatalogue)
}

type WebsiteConfiguration struct {
	LabOptions        map[string]string `json:"labOptions,omitempty"`
	Browser           json.RawMessage   `json:"browser,omitempty"`
	URL               string            `json:"url"`
	PathPrefixes      []string          `json:"pathPrefixes"`
	MaxRequests       int               `json:"maxRequests"`
	MaxPages          int               `json:"maxPages"`
	CaptureScreenshot bool              `json:"captureScreenshot"`
	Workflow          string            `json:"workflow"`
	ChallengeID       string            `json:"challengeId,omitempty"`
	Difficulty        string            `json:"difficulty,omitempty"`
	Objective         string            `json:"objective,omitempty"`
}

func (w *WebsiteConfiguration) Validate(ip, domain string, ports []int) error {
	p, err := url.Parse(w.URL)
	if err != nil || p.User != nil || p.Fragment != "" || (p.Scheme != "http" && p.Scheme != "https") || p.Hostname() == "" || strings.ContainsAny(w.URL, "\\\r\n\t ") || len(w.URL) > 2048 {
		return errors.New("one canonical HTTP(S) website URL without credentials required")
	}
	host := strings.ToLower(p.Hostname())
	for _, blocked := range []string{"portswigger.net", "tryhackme.com", "hackthebox.com", "hackthebox.eu"} {
		if host == blocked || strings.HasSuffix(host, "."+blocked) {
			return errors.New("restricted platform automation is disabled; manual guidance only")
		}
	}
	if host != ip && host != domain {
		return errors.New("website URL must match the exact authorized target")
	}
	port := 80
	if p.Scheme == "https" {
		port = 443
	}
	if p.Port() != "" {
		port, err = strconv.Atoi(p.Port())
		if err != nil {
			return errors.New("invalid website port")
		}
	}
	allowed := false
	for _, value := range ports {
		allowed = allowed || value == port
	}
	if !allowed {
		return errors.New("website port is not authorized")
	}
	maximum := 40
	if len(w.Browser) > 0 {
		maximum = 80
	}
	if w.MaxRequests < 1 || w.MaxRequests > maximum || w.MaxPages < 1 || w.MaxPages > 8 || len(w.PathPrefixes) < 1 || len(w.PathPrefixes) > 8 || len(w.Objective) > 500 {
		return errors.New("bounded website paths, requests, pages and objective required")
	}
	if w.Workflow != "ASSESSMENT" && w.Workflow != "TRAINING" {
		return errors.New("unsupported website workflow")
	}
	return validateWebsiteBrowser(w)
}

// Private session/HAR ingestion stays in operator-authenticated routes. It is
// never exposed as a model authorization or MCP-token tool.
func (s *HexWorkspaceService) ImportWebsiteInputs(c *gin.Context) {
	_, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1048576)
	var payload struct {
		SessionHeaders map[string]string `json:"sessionHeaders"`
		HAR            json.RawMessage   `json:"har"`
		Requests       []struct {
			Method string `json:"method"`
			URL    string `json:"url"`
		} `json:"requests"`
	}
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&payload) != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("bounded session or HAR input required"))
		return
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("one website input object required"))
		return
	}
	requests := []map[string]string{}
	for _, r := range payload.Requests {
		requests = append(requests, map[string]string{"method": r.Method, "url": r.URL})
	}
	if len(payload.HAR) > 0 {
		var har struct {
			Log struct {
				Entries []struct {
					Request struct {
						Method   string          `json:"method"`
						URL      string          `json:"url"`
						PostData json.RawMessage `json:"postData"`
					} `json:"request"`
				} `json:"entries"`
			} `json:"log"`
		}
		if json.Unmarshal(payload.HAR, &har) != nil || len(har.Log.Entries) == 0 || len(har.Log.Entries) > 16 {
			response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("HAR accepts one to sixteen requests"))
			return
		}
		for _, entry := range har.Log.Entries {
			if len(entry.Request.PostData) > 0 && string(entry.Request.PostData) != "null" {
				response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("body-bearing HAR replay is disabled"))
				return
			}
			requests = append(requests, map[string]string{"method": entry.Request.Method, "url": entry.Request.URL})
		}
	}
	input := map[string]any{"sessionHeaders": payload.SessionHeaders}
	if input["sessionHeaders"] == nil || payload.SessionHeaders == nil {
		input["sessionHeaders"] = map[string]string{}
	}
	if len(requests) > 0 {
		input["requests"] = requests
	}
	encoded, _ := json.Marshal(input)
	if len(encoded) > 50000 {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("sanitized website input too large"))
		return
	}
	raw, ok := s.labCall(c, "lab_web_import", map[string]any{"identity": who, "payload": input}, "")
	if ok {
		response.Success(c, 200, raw)
	}
}
func (s *HexWorkspaceService) ReviewWebsiteFinding(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	var payload struct {
		FindingID string   `json:"findingId"`
		Status    string   `json:"status"`
		Note      string   `json:"note"`
		Positive  []string `json:"positiveEvidenceIds"`
		Negative  []string `json:"negativeEvidenceIds"`
	}
	if strictLabJSON(c, &payload) != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("structured website finding review required"))
		return
	}
	raw, ok := s.labCall(c, "lab_web_review", map[string]any{"identity": who, "payload": payload}, "")
	if !ok {
		return
	}
	state, err := tools.CallKaliLab(c.Request.Context(), "lab_status", map[string]any{"identity": who}, "")
	if err != nil || s.persistLabFindings(c, run.ID, state) != nil {
		response.Error(c, response.ErrInternal, errors.New("review retained on host; finding ledger synchronization unavailable"))
		return
	}
	s.recordEvent(c.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "audit", Phase: "web_review", Severity: "INFO", Message: "Operator reviewed evidence-backed website finding lifecycle."})
	response.Success(c, 200, raw)
}
func (s *HexWorkspaceService) persistWebsiteArtifacts(c *gin.Context, runID string, raw json.RawMessage) error {
	var op struct {
		ID     string `json:"id"`
		Result struct {
			Web struct {
				Artifacts []struct {
					ID  string `json:"id"`
					SHA string `json:"sha256"`
				} `json:"artifacts"`
			} `json:"web"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &op) != nil {
		return errors.New("invalid website evidence")
	}
	for _, item := range op.Result.Web.Artifacts {
		var existing struct {
			SHA string `gorm:"column:sha256"`
		}
		if err := s.db.Raw(`SELECT sha256 FROM hex_workspace_web_artifacts WHERE tenant_id=? AND run_id=? AND owner_user_id=? AND artifact_id=?`, s.tenantID, runID, c.GetUint64("uid"), item.ID).Scan(&existing).Error; err == nil && existing.SHA == item.SHA {
			continue
		}
		value, err := tools.CallKaliLab(c.Request.Context(), "lab_web_artifact", map[string]any{"identity": map[string]any{"tenant": s.tenantID, "runId": runID, "ownerId": c.GetUint64("uid")}, "artifactId": item.ID}, "")
		if err != nil {
			return errors.New("browser artifact transport unavailable")
		}
		var artifact struct {
			ID      string `json:"id"`
			SHA     string `json:"sha256"`
			Content string `json:"base64"`
			Type    string `json:"contentType"`
		}
		if json.Unmarshal(value, &artifact) != nil {
			return errors.New("invalid browser artifact reply")
		}
		content, err := base64.StdEncoding.DecodeString(artifact.Content)
		hash := sha256.Sum256(content)
		if err != nil || len(content) > 262144 || !bytes.HasPrefix(content, []byte("\x89PNG\r\n\x1a\n")) || artifact.ID != item.ID || artifact.SHA != item.SHA || hex.EncodeToString(hash[:]) != item.SHA || artifact.Type != "image/png" {
			return errors.New("browser artifact integrity rejected")
		}
		if err = s.db.Exec(`INSERT INTO hex_workspace_web_artifacts(tenant_id,run_id,owner_user_id,operation_id,artifact_id,content_type,sha256,content_base64) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(tenant_id,run_id,owner_user_id,artifact_id) DO NOTHING`, s.tenantID, runID, c.GetUint64("uid"), op.ID, item.ID, "image/png", item.SHA, artifact.Content).Error; err != nil {
			return errors.New("browser artifact persistence unavailable")
		}
	}
	return nil
}
func (s *HexWorkspaceService) WebsiteArtifact(c *gin.Context) {
	run, _, ok := s.labIdentity(c)
	if !ok {
		return
	}
	id := c.Param("artifactID")
	if len(id) != 64 {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("invalid artifact ID"))
		return
	}
	var item struct {
		ContentBase64 string
		Sha256        string
	}
	if err := s.db.Raw(`SELECT content_base64,sha256 FROM hex_workspace_web_artifacts WHERE tenant_id=? AND owner_user_id=? AND run_id=? AND artifact_id=?`, s.tenantID, c.GetUint64("uid"), run.ID, id).Scan(&item).Error; err != nil && !gorm.IsRecordNotFoundError(err) {
		response.Error(c, response.ErrInternal, errors.New("website artifact persistence unavailable"))
		return
	}
	if item.ContentBase64 == "" {
		response.Error(c, response.ErrHexWorkspaceNotFound, errors.New("owned website artifact not found"))
		return
	}
	raw, err := base64.StdEncoding.DecodeString(item.ContentBase64)
	hash := sha256.Sum256(raw)
	if err != nil || hex.EncodeToString(hash[:]) != item.Sha256 {
		response.Error(c, response.ErrInternal, errors.New("artifact integrity failed"))
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Data(200, "image/png", raw)
}
func orderedWebsiteHeaders(values map[string]string) []any {
	headers := []any{}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		headers = append(headers, map[string]string{"name": name, "value": values[name]})
	}
	return headers
}
func (s *HexWorkspaceService) ExportWebsiteHAR(c *gin.Context) {
	_, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	raw, ok := s.labCall(c, "lab_status", map[string]any{"identity": who}, "")
	if !ok {
		return
	}
	var state struct {
		Web struct {
			Requests []struct {
				URL      string            `json:"url"`
				Method   string            `json:"method"`
				Status   int               `json:"status"`
				Started  float64           `json:"startedAt"`
				Duration float64           `json:"durationMs"`
				Headers  map[string]string `json:"responseHeaders"`
				SHA      string            `json:"responseSha256"`
				Size     int               `json:"responseBytes"`
			} `json:"requests"`
		} `json:"web"`
	}
	if json.Unmarshal(raw, &state) != nil {
		response.Error(c, response.ErrInternal, errors.New("website observations unavailable"))
		return
	}
	entries := []any{}
	for _, r := range state.Web.Requests {
		headers := orderedWebsiteHeaders(r.Headers)
		entries = append(entries, map[string]any{"startedDateTime": time.UnixMilli(int64(r.Started * 1000)).UTC().Format(time.RFC3339Nano), "time": r.Duration, "request": map[string]any{"method": r.Method, "url": r.URL, "headers": []any{}, "cookies": []any{}, "httpVersion": "HTTP/1.1"}, "response": map[string]any{"status": r.Status, "headers": headers, "cookies": []any{}, "content": map[string]any{"size": r.Size, "_sha256": r.SHA, "_bodyOmitted": true}}, "_sanitized": true})
	}
	c.Header("Content-Disposition", "attachment; filename=hexbounty-sanitized.har")
	c.JSON(200, map[string]any{"log": map[string]any{"version": "1.2", "creator": map[string]string{"name": "HexBounty", "version": "8.0"}, "entries": entries}})
}
func (s *HexWorkspaceService) persistWebsiteFindings(c *gin.Context, runID string, raw json.RawMessage) error {
	var state struct {
		Findings []json.RawMessage `json:"findings"`
	}
	if json.Unmarshal(raw, &state) != nil || len(state.Findings) > 128 {
		return errors.New("invalid website findings")
	}
	for _, body := range state.Findings {
		var f struct {
			ID         string `json:"id"`
			Status     string `json:"verificationStatus"`
			Severity   string `json:"severitySuggestion"`
			Confidence string `json:"confidence"`
		}
		if json.Unmarshal(body, &f) != nil || len(f.ID) != 72 {
			return errors.New("invalid website finding ID")
		}
		disposition := "needs_review"
		if f.Status == "VERIFIED" {
			disposition = "confirmed_observation"
		}
		if f.Status == "FALSE_POSITIVE" {
			disposition = "false_positive"
		}
		if err := s.db.Exec(`INSERT INTO hex_workspace_lab_findings(tenant_id,run_id,owner_user_id,finding_id,disposition,severity,confidence,body,updated_at) VALUES(?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(tenant_id,run_id,owner_user_id,finding_id) DO UPDATE SET disposition=excluded.disposition,severity=excluded.severity,confidence=excluded.confidence,body=excluded.body,updated_at=CURRENT_TIMESTAMP`+labFindingChangedSQL, s.tenantID, runID, c.GetUint64("uid"), f.ID, disposition, f.Severity, f.Confidence, string(body)).Error; err != nil {
			return err
		}
	}
	return nil
}
func (s *HexWorkspaceService) reportWebsite(c *gin.Context, run HexWorkspaceRun, raw json.RawMessage) {
	var data struct {
		AssessmentCoverage json.RawMessage      `json:"assessmentCoverage"`
		ToolExecutions     []json.RawMessage    `json:"toolExecutions"`
		BrowserTimeline    []json.RawMessage    `json:"browserTimeline"`
		BrowserPlans       []json.RawMessage    `json:"browserPlans"`
		KaliObservations   []json.RawMessage    `json:"kaliObservations"`
		Configuration      WebsiteConfiguration `json:"configuration"`
		Requests           []map[string]any     `json:"requests"`
		Pages              []map[string]any     `json:"pages"`
		Findings           []map[string]any     `json:"findings"`
		Completion         []map[string]any     `json:"completion"`
		Artifacts          []map[string]any     `json:"artifacts"`
		Budget             map[string]any       `json:"requestBudget"`
	}
	if json.Unmarshal(raw, &data) != nil || len(data.Requests) == 0 {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("real website HTTP evidence required before report generation"))
		return
	}
	if err := s.persistWebsiteFindings(c, run.ID, raw); err != nil {
		response.Error(c, response.ErrInternal, errors.New("website finding persistence unavailable"))
		return
	}
	verified, potential, inconclusive := []any{}, []any{}, []any{}
	for _, finding := range data.Findings {
		switch finding["verificationStatus"] {
		case "VERIFIED":
			verified = append(verified, finding)
		case "FALSE_POSITIVE":
			continue
		case "INCONCLUSIVE":
			inconclusive = append(inconclusive, finding)
		default:
			potential = append(potential, finding)
		}
	}
	status := "DRAFT — analyst review required"
	hasResponse := false
	for _, r := range data.Requests {
		if value, ok := r["status"].(float64); ok && value > 0 {
			hasResponse = true
		}
	}
	if !hasResponse {
		status = "INCONCLUSIVE — website unreachable; no HTTP response or vulnerability verification"
	}
	if data.Configuration.Workflow == "TRAINING" {
		status = "TRAINING INCONCLUSIVE — no completion claimed"
		for _, item := range data.Completion {
			if item["verified"] == true {
				status = "OWNED LAB OBJECTIVE VERIFIED"
			}
		}
	}
	evidence := []string{}
	performed := []any{}
	for _, r := range data.Requests {
		reference := fmt.Sprint(r["id"])
		if sha, ok := r["responseSha256"].(string); ok {
			reference += " sha256:" + sha
		} else {
			reference += " no HTTP response; transport error recorded"
		}
		evidence = append(evidence, reference)
		performed = append(performed, map[string]any{"method": r["method"], "url": r["url"], "status": r["status"], "errorType": r["errorType"]})
	}
	browserMethod := "Offline, JavaScript-disabled DOM capture"
	if len(data.Configuration.Browser) > 0 {
		browserMethod = "Actual JavaScript-enabled Playwright actions; direct IP sockets denied; exact-scope broker; only exact initially approved local POST data"
	}
	sections := map[string]any{"executiveSummary": status, "scope": data.Configuration, "methodology": []string{"Bounded exact-origin GET/HEAD inspection; no destructive payloads or credential guessing", browserMethod, "Only reviewed owned-training controls may verify a local objective"}, "assetsAndEndpoints": data.Pages, "testsPerformed": performed, "verifiedFindings": verified, "potentialIndicators": potential, "inconclusiveChecks": inconclusive, "riskAndRemediation": "Review context, positive/negative controls and business impact before treating an indicator as a vulnerability.", "evidenceReferences": evidence, "browserArtifacts": data.Artifacts, "browserActions": data.BrowserTimeline, "browserPlans": data.BrowserPlans, "labCompletion": data.Completion, "requestBudget": data.Budget, "finalAssessmentStatus": status}
	sections["assessmentCoverage"] = data.AssessmentCoverage
	sections["toolExecutions"] = data.ToolExecutions
	if len(data.AssessmentCoverage) > 0 {
		evidence = append(evidence, "Assessment coverage: "+string(data.AssessmentCoverage))
	}
	for _, item := range data.ToolExecutions {
		evidence = append(evidence, "Actual tool execution: "+string(item))
	}
	// Full reviewed finding and scope snapshots remain immutable report evidence,
	// even when the executive summary must be compacted.
	for _, observation := range data.KaliObservations {
		evidence = append(evidence, "Correlated Kali observation: "+string(observation))
	}
	for _, action := range data.BrowserTimeline {
		evidence = append(evidence, "Actual browser action: "+string(action))
	}
	for _, plan := range data.BrowserPlans {
		evidence = append(evidence, "Browser model plan (not authority): "+string(plan))
	}
	scopeSnapshot, _ := json.Marshal(data.Configuration)
	evidence = append(evidence, "Authorized website scope snapshot: "+string(scopeSnapshot))
	for _, finding := range data.Findings {
		snapshot, _ := json.Marshal(finding)
		evidence = append(evidence, "Website finding snapshot: "+string(snapshot))
	}
	for _, completion := range data.Completion {
		snapshot, _ := json.Marshal(completion)
		evidence = append(evidence, "Owned lab completion snapshot: "+string(snapshot))
	}
	summary, _ := json.Marshal(sections)
	if len(summary) > 9000 {
		sections["potentialIndicators"] = fmt.Sprintf("%d potential indicators; full immutable snapshots in report evidence", len(potential))
		sections["testsPerformed"] = fmt.Sprintf("%d actual HTTP requests; metadata and checksums in evidence ledger and sanitized HAR", len(performed))
		sections["evidenceReferences"] = "See complete report evidence array for scope, HTTP checksums, findings and lab controls."
		pages := []any{}
		for _, page := range data.Pages {
			value := fmt.Sprint(page["url"])
			if len(value) > 256 {
				value = value[:256] + "… (full endpoint in ledger)"
			}
			pages = append(pages, map[string]any{"url": value, "status": page["status"]})
		}
		sections["assetsAndEndpoints"] = pages
		sections["verifiedFindings"] = fmt.Sprintf("%d verified entries; exact finding/control snapshots retained in report evidence", len(verified))
		sections["inconclusiveChecks"] = fmt.Sprintf("%d inconclusive checks; no verified claim", len(inconclusive))
		sections["scope"] = map[string]any{"exactTarget": run.Target, "workflow": data.Configuration.Workflow, "maxRequests": data.Configuration.MaxRequests, "maxPages": data.Configuration.MaxPages, "fullScope": "Immutable scope snapshot in report evidence"}
		sections["labCompletion"] = status
		sections["browserActions"] = fmt.Sprintf("%d actual action receipts; full DOM and controls retained in immutable report evidence", len(data.BrowserTimeline))
		sections["browserPlans"] = fmt.Sprintf("%d bounded browser model decisions; full snapshots retained in evidence", len(data.BrowserPlans))
		summary, _ = json.Marshal(sections)
	}
	if len(summary) > 10000 {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("website report exceeds bounded summary"))
		return
	}
	references, err := s.researchReportReferences(c.GetUint64("uid"), run.ID)
	if err != nil {
		response.Error(c, response.ErrInternal, errors.New("research references unavailable; report was not created"))
		return
	}
	body, _ := json.Marshal(map[string]any{"runId": run.ID, "title": "Website security / owned lab assessment", "severity": "info", "asset": run.Target, "impact": "Potential observations remain unconfirmed. Verified entries require actual reviewed controls or analyst evidence; no AI description alone proves a vulnerability.", "reproductionSummary": string(summary), "evidence": evidence, "remediation": "Review cited endpoint evidence and apply application-specific remediation. Preserve authorization and minimize session exposure.", "references": references})
	c.Request.Body = io.NopCloser(bytes.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.Header.Set("Idempotency-Key", "web-report-"+hexReportHash(string(body)))
	s.CreateReport(c)
	if c.Writer.Status() == 200 || c.Writer.Status() == 201 {
		_ = s.labRunProgress(run.ID, c.GetUint64("uid"), "complete", "reporting")
	}
}

// WebsiteHint consumes the existing plan budget but never proposes operations,
// binds an execution plan or sends page/HAR content or credentials to the model.
func (s *HexWorkspaceService) WebsiteHint(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	var empty struct{}
	if strictLabJSON(c, &empty) != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("hint accepts no target, credential or executable arguments"))
		return
	}
	raw, ok := s.labCall(c, "lab_status", map[string]any{"identity": who}, "")
	if !ok {
		return
	}
	var state struct {
		ModelBusy bool `json:"modelBusy"`
		Scope     *struct {
			Target string                `json:"targetIp"`
			Web    *WebsiteConfiguration `json:"webConfig"`
		} `json:"scope"`
		Automation   *labDelegation `json:"automation"`
		Capabilities []struct {
			Name      string `json:"name"`
			Available bool   `json:"available"`
			Permitted bool   `json:"scopePermitted"`
		} `json:"capabilities"`
		Web struct {
			Findings []struct {
				Category string `json:"category"`
				Status   string `json:"verificationStatus"`
			} `json:"findings"`
		} `json:"web"`
	}
	if json.Unmarshal(raw, &state) != nil || state.Scope == nil || state.Scope.Web == nil || state.Automation == nil || state.Automation.Status == "cancelled" || state.Automation.Status == "failed" || state.Automation.Status == "running" || state.ModelBusy {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("active authorized website scope required for a hint"))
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
	ctx, cancel := context.WithTimeout(c.Request.Context(), 60*time.Second)
	defer cancel()
	key := "lab-plan:" + run.ID + ":" + reservation.ID
	s.mu.Lock()
	s.executions[key] = cancel
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.executions, key); s.mu.Unlock() }()
	available := []string{}
	for _, cap := range state.Capabilities {
		if cap.Available && cap.Permitted {
			available = append(available, cap.Name)
		}
	}
	facts, _ := json.Marshal(map[string]any{"findingCategoriesAndStatuses": state.Web.Findings, "difficulty": state.Scope.Web.Difficulty, "workflow": state.Scope.Web.Workflow})
	hint, err := tools.ProposeLabWorkflow(ctx, "Suggest one safe learning or investigation step for the already authorized website. This is a hint only: no command will execute and no success is inferred. Never request credentials or expand scope.", state.Scope.Target, available, facts, 1)
	hint.Summary = sanitizeAgentToolOutput(hint.Summary)
	for i := range hint.Steps {
		hint.Steps[i].Reason = sanitizeAgentToolOutput(hint.Steps[i].Reason)
	}
	status := "complete"
	if err != nil {
		status = "failed"
	}
	data := map[string]any{"hint": hint, "usage": map[string]int{"promptTokens": hint.PromptTokens, "outputTokens": hint.OutputTokens}, "executionAuthorized": false, "credentialsProvidedToModel": false}
	if err != nil {
		data["error"] = "Bounded local model hint unavailable; no action was dispatched."
	}
	cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	_, persistErr := tools.CallKaliLab(cleanup, "lab_plan_finish", map[string]any{"identity": who, "planId": reservation.ID, "status": status, "data": data}, "")
	if err != nil || persistErr != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, errors.New("model hint unavailable; no execution was dispatched"))
		return
	}
	s.recordEvent(c.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "agent", Phase: "web_hint", Severity: "INFO", Message: "Bounded Heretic learning hint retained; suggestion does not authorize or execute a tool."})
	response.Success(c, 200, data)
}
