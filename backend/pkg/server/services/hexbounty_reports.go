package services

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"hexbounty/pkg/server/response"

	"github.com/gin-gonic/gin"
	"github.com/jinzhu/gorm"
)

const (
	hexReportDraft       = "draft"
	hexReportDefaultSize = 25
	hexReportMaxSize     = 100
)

var hexReportSecretPattern = regexp.MustCompile(`(?i)(-----begin [^-]+ key-----|authorization\s*:\s*bearer|(?:password|secret|token|api[_-]?key|llm[_-]?server[_-]?key)\s*[:=])`)

type HexWorkspaceReport struct {
	ID                  string    `json:"id"`
	RunID               string    `json:"runId"`
	Title               string    `json:"title"`
	Severity            string    `json:"severity"`
	Asset               string    `json:"asset"`
	Impact              string    `json:"impact"`
	ReproductionSummary string    `json:"reproductionSummary"`
	Evidence            []string  `json:"evidence"`
	Remediation         string    `json:"remediation"`
	References          []string  `json:"references"`
	Status              string    `json:"status"`
	Revision            int       `json:"revision"`
	CreatedAt           time.Time `json:"createdAt"`
	UpdatedAt           time.Time `json:"updatedAt"`
	OwnerID             uint64    `json:"-"`
}

type HexWorkspaceResourceEvent struct {
	Sequence     int64           `json:"sequence"`
	ResourceType string          `json:"resourceType"`
	ResourceID   string          `json:"resourceId"`
	RunID        string          `json:"runId"`
	EventType    string          `json:"eventType"`
	Severity     string          `json:"severity"`
	Message      string          `json:"message"`
	Payload      json.RawMessage `json:"payload"`
	CreatedAt    time.Time       `json:"createdAt"`
	OwnerID      uint64          `json:"-"`
}

type hexReportRow struct {
	ID                  string    `gorm:"column:id"`
	OwnerID             uint64    `gorm:"column:owner_user_id"`
	RunID               string    `gorm:"column:run_id"`
	Title               string    `gorm:"column:title"`
	Severity            string    `gorm:"column:severity"`
	Asset               string    `gorm:"column:asset"`
	Impact              string    `gorm:"column:impact"`
	ReproductionSummary string    `gorm:"column:reproduction_summary"`
	Evidence            []byte    `gorm:"column:evidence"`
	Remediation         string    `gorm:"column:remediation"`
	References          []byte    `gorm:"column:reference_urls"`
	Status              string    `gorm:"column:status"`
	Revision            int       `gorm:"column:revision"`
	CreatedAt           time.Time `gorm:"column:created_at"`
	UpdatedAt           time.Time `gorm:"column:updated_at"`
}

type hexReportEventRow struct {
	Sequence     int64     `gorm:"column:sequence"`
	ResourceType string    `gorm:"column:resource_type"`
	ResourceID   string    `gorm:"column:report_id"`
	RunID        string    `gorm:"column:run_id"`
	OwnerID      uint64    `gorm:"column:owner_user_id"`
	EventType    string    `gorm:"column:event_type"`
	Severity     string    `gorm:"column:severity"`
	Message      string    `gorm:"column:message"`
	Payload      []byte    `gorm:"column:payload"`
	CreatedAt    time.Time `gorm:"column:created_at"`
}

type hexCreateReportRequest struct {
	RunID               string   `json:"runId" binding:"required,max=100"`
	Title               string   `json:"title" binding:"required,max=300"`
	Severity            string   `json:"severity" binding:"required,max=32"`
	Asset               string   `json:"asset" binding:"max=500"`
	Impact              string   `json:"impact" binding:"required,max=10000"`
	ReproductionSummary string   `json:"reproductionSummary" binding:"required,max=10000"`
	Evidence            []string `json:"evidence"`
	Remediation         string   `json:"remediation" binding:"max=10000"`
	References          []string `json:"references"`
}

type hexUpdateReportRequest struct {
	Title               *string   `json:"title"`
	Severity            *string   `json:"severity"`
	Asset               *string   `json:"asset"`
	Impact              *string   `json:"impact"`
	ReproductionSummary *string   `json:"reproductionSummary"`
	Evidence            *[]string `json:"evidence"`
	Remediation         *string   `json:"remediation"`
	References          *[]string `json:"references"`
}

type hexReportCursor struct {
	CreatedAt time.Time `json:"createdAt"`
	ID        string    `json:"id"`
}

func (s *HexWorkspaceService) CreateReport(c *gin.Context) {
	if !s.requireReportPrivilege(c, "hex.reports.create") {
		return
	}
	var req hexCreateReportRequest
	if c.ShouldBindJSON(&req) != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
		return
	}
	normalizeCreateReport(&req)
	if !validCreateReport(req) || containsReportSecret(req) {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
		return
	}

	key := strings.TrimSpace(c.GetHeader("Idempotency-Key"))
	if key == "" || len(key) > 200 {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
		return
	}
	uid := c.GetUint64("uid")
	keyHash := hexReportHash(key)
	requestHash := hashReportJSON(req)

	var existing struct {
		RequestHash    string `gorm:"column:request_hash"`
		ResponseJSON   []byte `gorm:"column:response_json"`
		ResponseStatus int    `gorm:"column:response_status"`
	}
	query := s.db.Raw(`SELECT request_hash, response_json, response_status
		FROM hex_workspace_report_idempotency
		WHERE tenant_id = ? AND owner_user_id = ? AND idempotency_key_hash = ?`,
		s.tenantID, uid, keyHash).Scan(&existing)
	if query.Error != nil && !gorm.IsRecordNotFoundError(query.Error) {
		response.Error(c, response.ErrInternal, query.Error)
		return
	}
	if existing.RequestHash != "" {
		if existing.RequestHash != requestHash {
			response.Error(c, response.ErrHexWorkspaceIdempotencyConflict, nil)
			return
		}
		var report HexWorkspaceReport
		if json.Unmarshal(existing.ResponseJSON, &report) != nil {
			response.Error(c, response.ErrInternal, nil)
			return
		}
		response.Success(c, existing.ResponseStatus, report)
		return
	}

	admin := hasReportPrivilege(c, "hex.reports.admin")
	if !s.reportRunExists(req.RunID, uid, admin) {
		response.Error(c, response.ErrHexWorkspaceNotFound, nil)
		return
	}
	reportID, err := newHexWorkspaceID()
	if err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	now := time.Now().UTC()
	report := HexWorkspaceReport{ID: reportID, RunID: req.RunID, Title: req.Title, Severity: req.Severity,
		Asset: req.Asset, Impact: req.Impact, ReproductionSummary: req.ReproductionSummary,
		Evidence: req.Evidence, Remediation: req.Remediation, References: req.References,
		Status: hexReportDraft, Revision: 1, CreatedAt: now, UpdatedAt: now, OwnerID: uid}
	responseJSON, _ := json.Marshal(report)
	evidenceJSON, _ := json.Marshal(req.Evidence)
	referencesJSON, _ := json.Marshal(req.References)

	tx := s.db.Begin()
	if tx.Error != nil {
		response.Error(c, response.ErrInternal, tx.Error)
		return
	}
	if err := tx.Exec(`INSERT INTO hex_workspace_reports
		(id, tenant_id, owner_user_id, created_by_user_id, run_id, title, severity, asset, impact,
		reproduction_summary, evidence, remediation, reference_urls, status, revision, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		report.ID, s.tenantID, uid, uid, report.RunID, report.Title, report.Severity, report.Asset,
		report.Impact, report.ReproductionSummary, string(evidenceJSON), report.Remediation,
		string(referencesJSON), report.Status, report.Revision, report.CreatedAt, report.UpdatedAt).Error; err != nil {
		tx.Rollback()
		response.Error(c, response.ErrInternal, err)
		return
	}
	sequence, err := s.insertReportEvent(tx, uid, uid, report, "created", "Report draft created.", `{"action":"report.created"}`)
	auditErr := error(nil)
	if err == nil {
		auditErr = tx.Exec(`INSERT INTO hex_workspace_report_audit_events
		(tenant_id, report_id, run_id, actor_user_id, action, outcome, payload)
		VALUES (?, ?, ?, ?, 'created', 'success', ?)
		`, s.tenantID, report.ID, report.RunID, uid, `{"status":"draft"}`).Error
	}
	if err == nil && auditErr == nil {
		err = tx.Exec(`INSERT INTO hex_workspace_report_idempotency
		(tenant_id, owner_user_id, idempotency_key_hash, request_hash, report_id, response_status, response_json)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, s.tenantID, uid, keyHash, requestHash, report.ID, http.StatusCreated, string(responseJSON)).Error
	}
	if err != nil || auditErr != nil {
		tx.Rollback()
		if err != nil {
			response.Error(c, response.ErrInternal, err)
		} else {
			response.Error(c, response.ErrInternal, nil)
		}
		return
	}
	if err := tx.Commit().Error; err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	s.publishResource(HexWorkspaceResourceEvent{Sequence: sequence, ResourceType: "report", ResourceID: report.ID,
		RunID: report.RunID, EventType: "created", Severity: "INFO", Message: "Report draft created.",
		Payload: json.RawMessage(`{"action":"report.created"}`), CreatedAt: now})
	response.Success(c, http.StatusCreated, report)
}

func (s *HexWorkspaceService) ListReports(c *gin.Context) {
	if !s.requireReportPrivilege(c, "hex.reports.view") {
		return
	}
	uid := c.GetUint64("uid")
	admin := hasReportPrivilege(c, "hex.reports.admin")
	limit := hexReportDefaultSize
	if raw := c.Query("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > hexReportMaxSize {
			response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
			return
		}
		limit = parsed
	}
	args := []any{s.tenantID}
	where := `tenant_id = ? AND deleted_at IS NULL`
	if !admin {
		where += ` AND owner_user_id = ?`
		args = append(args, uid)
	}
	if cursor := strings.TrimSpace(c.Query("cursor")); cursor != "" {
		var value hexReportCursor
		decoded, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil || json.Unmarshal(decoded, &value) != nil || value.ID == "" || value.CreatedAt.IsZero() {
			response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
			return
		}
		where += ` AND (created_at < ? OR (created_at = ? AND id < ?))`
		args = append(args, value.CreatedAt, value.CreatedAt, value.ID)
	}
	args = append(args, limit+1)
	var rows []hexReportRow
	if err := s.db.Raw(`SELECT id, owner_user_id, run_id, title, severity, asset, impact, reproduction_summary,
		evidence, remediation, reference_urls, status, revision, created_at, updated_at
		FROM hex_workspace_reports WHERE `+where+` ORDER BY created_at DESC, id DESC LIMIT ?`, args...).Scan(&rows).Error; err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	nextCursor := ""
	if len(rows) > limit {
		last := rows[limit-1]
		encoded, _ := json.Marshal(hexReportCursor{CreatedAt: last.CreatedAt, ID: last.ID})
		nextCursor = base64.RawURLEncoding.EncodeToString(encoded)
		rows = rows[:limit]
	}
	reports := make([]HexWorkspaceReport, 0, len(rows))
	for _, row := range rows {
		report, err := decodeHexReport(row)
		if err != nil {
			response.Error(c, response.ErrInternal, err)
			return
		}
		reports = append(reports, report)
	}
	response.Success(c, http.StatusOK, gin.H{"reports": reports, "nextCursor": nextCursor})
}

func (s *HexWorkspaceService) GetReport(c *gin.Context) {
	if !s.requireReportPrivilege(c, "hex.reports.view") {
		return
	}
	report, ok := s.findReport(c, hasReportPrivilege(c, "hex.reports.admin"))
	if !ok {
		return
	}
	response.Success(c, http.StatusOK, report)
}

func (s *HexWorkspaceService) UpdateReport(c *gin.Context) {
	if !s.requireReportPrivilege(c, "hex.reports.edit") {
		return
	}
	admin := hasReportPrivilege(c, "hex.reports.admin")
	report, ok := s.findReport(c, admin)
	if !ok {
		return
	}
	var req hexUpdateReportRequest
	if c.ShouldBindJSON(&req) != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
		return
	}
	if !validUpdateReport(req) || containsUpdateReportSecret(req) {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
		return
	}
	applyUpdateReport(&report, req)
	if report.Title == "" || report.Severity == "" || report.Impact == "" || report.ReproductionSummary == "" {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
		return
	}
	report.Revision++
	report.UpdatedAt = time.Now().UTC()
	evidenceJSON, _ := json.Marshal(report.Evidence)
	referencesJSON, _ := json.Marshal(report.References)
	tx := s.db.Begin()
	if tx.Error != nil {
		response.Error(c, response.ErrInternal, tx.Error)
		return
	}
	if err := tx.Exec(`UPDATE hex_workspace_reports SET title=?, severity=?, asset=?, impact=?,
		reproduction_summary=?, evidence=?, remediation=?, reference_urls=?, revision=?, updated_at=?
		WHERE tenant_id=? AND id=? AND deleted_at IS NULL`, report.Title, report.Severity, report.Asset,
		report.Impact, report.ReproductionSummary, string(evidenceJSON), report.Remediation,
		string(referencesJSON), report.Revision, report.UpdatedAt, s.tenantID, report.ID).Error; err != nil {
		tx.Rollback()
		response.Error(c, response.ErrInternal, err)
		return
	}
	payload := fmt.Sprintf(`{"action":"report.updated","revision":%d}`, report.Revision)
	sequence, err := s.insertReportEvent(tx, c.GetUint64("uid"), report.OwnerID, report, "updated", "Report draft updated.", payload)
	if err == nil {
		err = tx.Exec(`INSERT INTO hex_workspace_report_audit_events
			(tenant_id, report_id, run_id, actor_user_id, action, outcome, payload)
			VALUES (?, ?, ?, ?, 'updated', 'success', ?)`, s.tenantID, report.ID, report.RunID, c.GetUint64("uid"), payload).Error
	}
	if err != nil {
		tx.Rollback()
		response.Error(c, response.ErrInternal, err)
		return
	}
	if err := tx.Commit().Error; err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	s.publishResource(HexWorkspaceResourceEvent{Sequence: sequence, ResourceType: "report", ResourceID: report.ID,
		RunID: report.RunID, EventType: "updated", Severity: "INFO", Message: "Report draft updated.",
		Payload: json.RawMessage(payload), CreatedAt: report.UpdatedAt})
	response.Success(c, http.StatusOK, report)
}

func (s *HexWorkspaceService) DeleteReport(c *gin.Context) {
	if !s.requireReportPrivilege(c, "hex.reports.delete") {
		return
	}
	report, ok := s.findReport(c, hasReportPrivilege(c, "hex.reports.admin"))
	if !ok {
		return
	}
	now := time.Now().UTC()
	tx := s.db.Begin()
	if tx.Error != nil {
		response.Error(c, response.ErrInternal, tx.Error)
		return
	}
	if err := tx.Exec(`UPDATE hex_workspace_reports SET deleted_at=?, updated_at=?
		WHERE tenant_id=? AND id=? AND deleted_at IS NULL`, now, now, s.tenantID, report.ID).Error; err != nil {
		tx.Rollback()
		response.Error(c, response.ErrInternal, err)
		return
	}
	payload := `{"action":"report.deleted"}`
	sequence, err := s.insertReportEvent(tx, c.GetUint64("uid"), report.OwnerID, report, "deleted", "Report draft deleted.", payload)
	if err == nil {
		err = tx.Exec(`INSERT INTO hex_workspace_report_audit_events
			(tenant_id, report_id, run_id, actor_user_id, action, outcome, payload)
			VALUES (?, ?, ?, ?, 'deleted', 'success', ?)`, s.tenantID, report.ID, report.RunID, c.GetUint64("uid"), payload).Error
	}
	if err != nil {
		tx.Rollback()
		response.Error(c, response.ErrInternal, err)
		return
	}
	if err := tx.Commit().Error; err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	s.publishResource(HexWorkspaceResourceEvent{Sequence: sequence, ResourceType: "report", ResourceID: report.ID,
		RunID: report.RunID, EventType: "deleted", Severity: "INFO", Message: "Report draft deleted.",
		Payload: json.RawMessage(payload), CreatedAt: now})
	response.Success(c, http.StatusOK, gin.H{"deleted": true, "reportId": report.ID})
}

func (s *HexWorkspaceService) StreamResourceEvents(c *gin.Context) {
	if !s.requireReportPrivilege(c, "hex.reports.view") {
		return
	}
	uid := c.GetUint64("uid")
	admin := hasReportPrivilege(c, "hex.reports.admin")
	lastID, _ := strconv.ParseInt(c.GetHeader("Last-Event-ID"), 10, 64)
	if lastID < 0 {
		lastID = 0
	}
	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")
	c.Status(http.StatusOK)
	ch := make(chan HexWorkspaceResourceEvent, 32)
	s.subscribeResource(ch)
	defer s.unsubscribeResource(ch)
	for _, event := range s.reportEventsAfter(uid, admin, lastID) {
		if event.Sequence > lastID {
			if !writeHexResourceSSE(c, event) {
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
			if event.Sequence <= lastID || !s.resourceEventVisible(event, uid, admin) {
				continue
			}
			if !writeHexResourceSSE(c, event) {
				return
			}
			lastID = event.Sequence
		}
	}
}

func (s *HexWorkspaceService) requireReportPrivilege(c *gin.Context, privilege string) bool {
	if c.GetUint64("uid") == 0 {
		response.Error(c, response.ErrAuthRequired, nil)
		return false
	}
	if !hasReportPrivilege(c, privilege) && !hasReportPrivilege(c, "hex.reports.admin") {
		response.Error(c, response.ErrNotPermitted, nil)
		return false
	}
	return true
}

func hasReportPrivilege(c *gin.Context, privilege string) bool {
	for _, value := range c.GetStringSlice("prm") {
		if value == privilege {
			return true
		}
	}
	return false
}

func (s *HexWorkspaceService) reportRunExists(runID string, uid uint64, admin bool) bool {
	var id string
	where := `tenant_id = ? AND id = ?`
	args := []any{s.tenantID, runID}
	if !admin {
		where += ` AND user_id = ?`
		args = append(args, uid)
	}
	return s.db.Raw(`SELECT id FROM hex_workspace_runs WHERE `+where, args...).Row().Scan(&id) == nil && id != ""
}

func (s *HexWorkspaceService) findReport(c *gin.Context, admin bool) (HexWorkspaceReport, bool) {
	var row hexReportRow
	where := `tenant_id = ? AND id = ? AND deleted_at IS NULL`
	args := []any{s.tenantID, c.Param("reportID")}
	if !admin {
		where += ` AND owner_user_id = ?`
		args = append(args, c.GetUint64("uid"))
	}
	if err := s.db.Raw(`SELECT id, owner_user_id, run_id, title, severity, asset, impact, reproduction_summary,
		evidence, remediation, reference_urls, status, revision, created_at, updated_at
		FROM hex_workspace_reports WHERE `+where, args...).Scan(&row).Error; err != nil || row.ID == "" {
		response.Error(c, response.ErrHexWorkspaceNotFound, nil)
		return HexWorkspaceReport{}, false
	}
	report, err := decodeHexReport(row)
	if err != nil {
		response.Error(c, response.ErrInternal, err)
		return HexWorkspaceReport{}, false
	}
	return report, true
}

func decodeHexReport(row hexReportRow) (HexWorkspaceReport, error) {
	var evidence, references []string
	if len(row.Evidence) == 0 {
		evidence = []string{}
	} else if err := json.Unmarshal(row.Evidence, &evidence); err != nil {
		return HexWorkspaceReport{}, err
	}
	if len(row.References) == 0 {
		references = []string{}
	} else if err := json.Unmarshal(row.References, &references); err != nil {
		return HexWorkspaceReport{}, err
	}
	return HexWorkspaceReport{ID: row.ID, RunID: row.RunID, Title: row.Title, Severity: row.Severity,
		Asset: row.Asset, Impact: row.Impact, ReproductionSummary: row.ReproductionSummary,
		Evidence: evidence, Remediation: row.Remediation, References: references, Status: row.Status,
		Revision: row.Revision, CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt, OwnerID: row.OwnerID}, nil
}

func normalizeCreateReport(req *hexCreateReportRequest) {
	req.RunID, req.Title, req.Severity = strings.TrimSpace(req.RunID), strings.TrimSpace(req.Title), strings.TrimSpace(req.Severity)
	req.Asset, req.Impact = strings.TrimSpace(req.Asset), strings.TrimSpace(req.Impact)
	req.ReproductionSummary, req.Remediation = strings.TrimSpace(req.ReproductionSummary), strings.TrimSpace(req.Remediation)
	req.Evidence = normalizeReportStrings(req.Evidence)
	req.References = normalizeReportStrings(req.References)
}

func normalizeReportStrings(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

func validCreateReport(req hexCreateReportRequest) bool {
	return req.RunID != "" && req.Title != "" && req.Severity != "" && req.Impact != "" && req.ReproductionSummary != ""
}

func containsReportSecret(req hexCreateReportRequest) bool {
	values := append([]string{req.Title, req.Severity, req.Asset, req.Impact, req.ReproductionSummary, req.Remediation}, req.Evidence...)
	values = append(values, req.References...)
	for _, value := range values {
		if hexReportSecretPattern.MatchString(value) {
			return true
		}
	}
	return false
}

func validUpdateReport(req hexUpdateReportRequest) bool {
	if req.Title == nil && req.Severity == nil && req.Asset == nil && req.Impact == nil && req.ReproductionSummary == nil && req.Evidence == nil && req.Remediation == nil && req.References == nil {
		return false
	}
	if req.Title != nil && len(*req.Title) > 300 || req.Severity != nil && len(*req.Severity) > 32 ||
		req.Asset != nil && len(*req.Asset) > 500 || req.Impact != nil && len(*req.Impact) > 10000 ||
		req.ReproductionSummary != nil && len(*req.ReproductionSummary) > 10000 || req.Remediation != nil && len(*req.Remediation) > 10000 {
		return false
	}
	for _, values := range [][]string{valueOrEmpty(req.Evidence), valueOrEmpty(req.References)} {
		for _, value := range values {
			if len(value) > 10000 {
				return false
			}
		}
	}
	return true
}

func valueOrEmpty(values *[]string) []string {
	if values == nil {
		return nil
	}
	return *values
}

func containsUpdateReportSecret(req hexUpdateReportRequest) bool {
	values := make([]string, 0, 8)
	for _, value := range []*string{req.Title, req.Severity, req.Asset, req.Impact, req.ReproductionSummary, req.Remediation} {
		if value != nil {
			values = append(values, *value)
		}
	}
	if req.Evidence != nil {
		values = append(values, (*req.Evidence)...)
	}
	if req.References != nil {
		values = append(values, (*req.References)...)
	}
	for _, value := range values {
		if hexReportSecretPattern.MatchString(value) {
			return true
		}
	}
	return false
}

func applyUpdateReport(report *HexWorkspaceReport, req hexUpdateReportRequest) {
	if req.Title != nil {
		report.Title = strings.TrimSpace(*req.Title)
	}
	if req.Severity != nil {
		report.Severity = strings.TrimSpace(*req.Severity)
	}
	if req.Asset != nil {
		report.Asset = strings.TrimSpace(*req.Asset)
	}
	if req.Impact != nil {
		report.Impact = strings.TrimSpace(*req.Impact)
	}
	if req.ReproductionSummary != nil {
		report.ReproductionSummary = strings.TrimSpace(*req.ReproductionSummary)
	}
	if req.Evidence != nil {
		report.Evidence = normalizeReportStrings(*req.Evidence)
	}
	if req.Remediation != nil {
		report.Remediation = strings.TrimSpace(*req.Remediation)
	}
	if req.References != nil {
		report.References = normalizeReportStrings(*req.References)
	}
}

func hexReportHash(value any) string {
	hash := sha256.Sum256([]byte(fmt.Sprint(value)))
	return hex.EncodeToString(hash[:])
}

func hashReportJSON(value any) string {
	data, _ := json.Marshal(value)
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func (s *HexWorkspaceService) insertReportEvent(tx *gorm.DB, uid, ownerID uint64, report HexWorkspaceReport, eventType, message, payload string) (int64, error) {
	result := tx.Exec(`INSERT INTO hex_workspace_report_events
		(tenant_id, resource_type, report_id, run_id, owner_user_id, actor_user_id, event_type, severity, message, payload)
		VALUES (?, 'report', ?, ?, ?, ?, ?, 'INFO', ?, ?)`, s.tenantID, report.ID, report.RunID,
		ownerID, uid, eventType, message, payload)
	if result.Error != nil {
		return 0, result.Error
	}
	var sequence int64
	err := tx.Raw(`SELECT sequence FROM hex_workspace_report_events WHERE tenant_id = ? AND report_id = ? ORDER BY sequence DESC LIMIT 1`, s.tenantID, report.ID).Row().Scan(&sequence)
	return sequence, err
}

func (s *HexWorkspaceService) reportEventsAfter(uid uint64, admin bool, after int64) []HexWorkspaceResourceEvent {
	where := `tenant_id = ? AND sequence > ?`
	args := []any{s.tenantID, after}
	if !admin {
		where += ` AND owner_user_id = ?`
		args = append(args, uid)
	}
	var rows []hexReportEventRow
	if err := s.db.Raw(`SELECT sequence, resource_type, report_id, run_id, owner_user_id, event_type, severity, message, payload, created_at
		FROM hex_workspace_report_events WHERE `+where+` ORDER BY sequence`, args...).Scan(&rows).Error; err != nil {
		return nil
	}
	events := make([]HexWorkspaceResourceEvent, 0, len(rows))
	for _, row := range rows {
		events = append(events, decodeHexReportEvent(row))
	}
	return events
}

func decodeHexReportEvent(row hexReportEventRow) HexWorkspaceResourceEvent {
	payload := json.RawMessage(row.Payload)
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	return HexWorkspaceResourceEvent{Sequence: row.Sequence, ResourceType: row.ResourceType,
		ResourceID: row.ResourceID, RunID: row.RunID, EventType: row.EventType, Severity: row.Severity,
		Message: row.Message, Payload: payload, CreatedAt: row.CreatedAt, OwnerID: row.OwnerID}
}

func (s *HexWorkspaceService) resourceEventVisible(event HexWorkspaceResourceEvent, uid uint64, admin bool) bool {
	return admin || event.OwnerID == uid
}

func (s *HexWorkspaceService) subscribeResource(ch chan HexWorkspaceResourceEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resourceSubscribers[ch] = struct{}{}
}

func (s *HexWorkspaceService) unsubscribeResource(ch chan HexWorkspaceResourceEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.resourceSubscribers, ch)
	close(ch)
}

func (s *HexWorkspaceService) publishResource(event HexWorkspaceResourceEvent) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch := range s.resourceSubscribers {
		select {
		case ch <- event:
		default:
		}
	}
}

func writeHexResourceSSE(c *gin.Context, event HexWorkspaceResourceEvent) bool {
	payload, err := json.Marshal(event)
	if err != nil {
		return false
	}
	_, err = fmt.Fprintf(c.Writer, "id: %d\nevent: workspace.report.%s\ndata: %s\n\n", event.Sequence, event.EventType, payload)
	if err != nil {
		return false
	}
	c.Writer.Flush()
	return true
}
