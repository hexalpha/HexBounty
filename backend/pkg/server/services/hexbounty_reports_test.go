package services

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jinzhu/gorm"
	"github.com/stretchr/testify/require"
)

func setupHexWorkspaceReportDB(t *testing.T) *gorm.DB {
	t.Helper()
	db := setupTestDB(t)
	for _, statement := range []string{
		`CREATE TABLE hex_workspace_lab_findings(tenant_id TEXT,run_id TEXT,owner_user_id INTEGER,finding_id TEXT,disposition TEXT,severity TEXT,confidence TEXT,body TEXT,updated_at DATETIME,PRIMARY KEY(tenant_id,run_id,owner_user_id,finding_id))`,
		`CREATE TABLE hex_workspace_lab_executions (tenant_id TEXT,run_id TEXT,owner_user_id INTEGER,operation_id TEXT,status TEXT,invocation TEXT,result TEXT,updated_at DATETIME,PRIMARY KEY(tenant_id,run_id,owner_user_id,operation_id))`,
		`CREATE TABLE hex_workspace_runs (
			id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, user_id INTEGER NOT NULL,
			program TEXT NOT NULL, target TEXT NOT NULL, allowed_assets TEXT NOT NULL,
			excluded_assets TEXT NOT NULL, notes TEXT NOT NULL, mode TEXT NOT NULL,
			status TEXT NOT NULL, current_phase TEXT NOT NULL, idempotency_key TEXT NOT NULL,
			created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL
		)`,
		`CREATE TABLE hex_workspace_reports (
			id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, owner_user_id INTEGER NOT NULL,
			created_by_user_id INTEGER NOT NULL, run_id TEXT NOT NULL, title TEXT NOT NULL,
			severity TEXT NOT NULL, asset TEXT NOT NULL, impact TEXT NOT NULL,
			reproduction_summary TEXT NOT NULL, evidence TEXT NOT NULL, remediation TEXT NOT NULL,
			reference_urls TEXT NOT NULL, status TEXT NOT NULL, revision INTEGER NOT NULL,
			created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, deleted_at DATETIME
		)`,
		`CREATE TABLE hex_workspace_report_idempotency (
			id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, owner_user_id INTEGER NOT NULL,
			idempotency_key_hash TEXT NOT NULL, request_hash TEXT NOT NULL, report_id TEXT NOT NULL,
			response_status INTEGER NOT NULL, response_json TEXT NOT NULL, created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE hex_workspace_report_audit_events (
			id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, report_id TEXT NOT NULL,
			run_id TEXT NOT NULL, actor_user_id INTEGER NOT NULL, action TEXT NOT NULL,
			outcome TEXT NOT NULL, payload TEXT NOT NULL, created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE hex_workspace_report_events (
			sequence INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, resource_type TEXT NOT NULL,
			report_id TEXT NOT NULL, run_id TEXT NOT NULL, owner_user_id INTEGER NOT NULL,
			actor_user_id INTEGER NOT NULL, event_type TEXT NOT NULL, severity TEXT NOT NULL,
			message TEXT NOT NULL, payload TEXT NOT NULL, created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
	} {
		require.NoError(t, db.Exec(statement).Error)
	}
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return db
}

func seedHexWorkspaceReportRun(t *testing.T, db *gorm.DB, tenant, runID string, uid uint64) {
	t.Helper()
	now := time.Now().UTC()
	require.NoError(t, db.Exec(`INSERT INTO hex_workspace_runs
		(id, tenant_id, user_id, program, target, allowed_assets, excluded_assets, notes,
		 mode, status, current_phase, idempotency_key, created_at, updated_at)
		VALUES (?, ?, ?, 'test program', 'example.test', '["example.test"]', '[]',
		 'authorized test', 'read-only', 'queued', 'intake', '', ?, ?)`,
		runID, tenant, uid, now, now).Error)
}

func newHexWorkspaceReportContext(method, path string, uid uint64, privs []string, body string) (*gin.Context, *httptest.ResponseRecorder) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set("uid", uid)
	c.Set("prm", privs)
	c.Request = httptest.NewRequest(method, path, strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	return c, w
}

func reportCreateBody(title string) string {
	return `{"runId":"run-report","title":"` + title + `","severity":"medium","asset":"example.test","impact":"Impact is documented.","reproductionSummary":"Reproduction is documented.","evidence":["terminal output reference"],"remediation":"Apply the documented fix.","references":["https://example.test/advisory"]}`
}

func reportIDFromResponse(t *testing.T, body []byte) string {
	t.Helper()
	var envelope struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(body, &envelope))
	require.NotEmpty(t, envelope.Data.ID)
	return envelope.Data.ID
}

func TestHexWorkspaceReports_CreateReplayConflictAndAudit(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	seedHexWorkspaceReportRun(t, db, "tenant-a", "run-report", 1)
	svc := NewHexWorkspaceService(db, "tenant-a")
	privs := []string{"hex.reports.create", "hex.reports.view", "hex.reports.edit", "hex.reports.delete"}
	c, w := newHexWorkspaceReportContext(http.MethodGet, "/api/v1/hex/workspace/reports", 1, privs, "")
	svc.ListReports(c)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), `"reports":[]`)

	c, w = newHexWorkspaceReportContext(http.MethodPost, "/api/v1/hex/workspace/reports", 1, privs, reportCreateBody("First report"))
	c.Request.Header.Set("Idempotency-Key", "report-key")
	svc.CreateReport(c)
	require.Equal(t, http.StatusCreated, w.Code)
	reportID := reportIDFromResponse(t, w.Body.Bytes())

	c, w = newHexWorkspaceReportContext(http.MethodPost, "/api/v1/hex/workspace/reports", 1, privs, reportCreateBody("First report"))
	c.Request.Header.Set("Idempotency-Key", "report-key")
	svc.CreateReport(c)
	require.Equal(t, http.StatusCreated, w.Code)
	require.Equal(t, reportID, reportIDFromResponse(t, w.Body.Bytes()))

	c, w = newHexWorkspaceReportContext(http.MethodPost, "/api/v1/hex/workspace/reports", 1, privs, reportCreateBody("Different report"))
	c.Request.Header.Set("Idempotency-Key", "report-key")
	svc.CreateReport(c)
	require.Equal(t, http.StatusConflict, w.Code)
	require.Contains(t, w.Body.String(), "HexWorkspace.IdempotencyConflict")

	var audits, events int
	require.NoError(t, db.Raw("SELECT COUNT(*) FROM hex_workspace_report_audit_events WHERE report_id = ?", reportID).Row().Scan(&audits))
	require.NoError(t, db.Raw("SELECT COUNT(*) FROM hex_workspace_report_events WHERE report_id = ?", reportID).Row().Scan(&events))
	require.Equal(t, 1, audits)
	require.Equal(t, 1, events)
}

func TestHexWorkspaceReports_ListUsesCursorPagination(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	seedHexWorkspaceReportRun(t, db, "tenant-a", "run-report", 1)
	svc := NewHexWorkspaceService(db, "tenant-a")
	privs := []string{"hex.reports.create", "hex.reports.view"}
	for _, fixture := range []struct{ key, title string }{{"cursor-one", "Cursor report A"}, {"cursor-two", "Cursor report B"}} {
		c, w := newHexWorkspaceReportContext(http.MethodPost, "/api/v1/hex/workspace/reports", 1, privs, reportCreateBody(fixture.title))
		c.Request.Header.Set("Idempotency-Key", fixture.key)
		svc.CreateReport(c)
		require.Equal(t, http.StatusCreated, w.Code)
	}
	c, w := newHexWorkspaceReportContext(http.MethodGet, "/api/v1/hex/workspace/reports?limit=1", 1, privs, "")
	svc.ListReports(c)
	require.Equal(t, http.StatusOK, w.Code)
	var page struct {
		Data struct {
			Reports    []HexWorkspaceReport `json:"reports"`
			NextCursor string               `json:"nextCursor"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	require.Len(t, page.Data.Reports, 1)
	require.NotEmpty(t, page.Data.NextCursor)

	c, w = newHexWorkspaceReportContext(http.MethodGet, "/api/v1/hex/workspace/reports?limit=1&cursor="+page.Data.NextCursor, 1, privs, "")
	svc.ListReports(c)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), `"reports":[`)
}

func TestHexWorkspaceReports_OwnerAdminSoftDeleteAndTenantDenial(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	seedHexWorkspaceReportRun(t, db, "tenant-a", "run-report", 1)
	seedHexWorkspaceReportRun(t, db, "tenant-a", "run-admin", 2)
	svc := NewHexWorkspaceService(db, "tenant-a")
	privs := []string{"hex.reports.create", "hex.reports.view", "hex.reports.edit", "hex.reports.delete"}
	c, w := newHexWorkspaceReportContext(http.MethodPost, "/api/v1/hex/workspace/reports", 1, privs, reportCreateBody("Owner report"))
	c.Request.Header.Set("Idempotency-Key", "owner-key")
	svc.CreateReport(c)
	require.Equal(t, http.StatusCreated, w.Code)
	reportID := reportIDFromResponse(t, w.Body.Bytes())
	c, w = newHexWorkspaceReportContext(http.MethodPatch, "/api/v1/hex/workspace/reports/"+reportID, 1, privs, `{"title":"Updated report"}`)
	c.Params = gin.Params{{Key: "reportID", Value: reportID}}
	svc.UpdateReport(c)
	require.Equal(t, http.StatusOK, w.Code)

	otherTenant := NewHexWorkspaceService(db, "tenant-b")
	c, w = newHexWorkspaceReportContext(http.MethodGet, "/api/v1/hex/workspace/reports/"+reportID, 1, privs, "")
	c.Params = gin.Params{{Key: "reportID", Value: reportID}}
	otherTenant.GetReport(c)
	require.Equal(t, http.StatusNotFound, w.Code)

	admin := []string{"hex.reports.admin", "hex.reports.view", "hex.reports.delete"}
	c, w = newHexWorkspaceReportContext(http.MethodDelete, "/api/v1/hex/workspace/reports/"+reportID, 9, admin, "")
	c.Params = gin.Params{{Key: "reportID", Value: reportID}}
	svc.DeleteReport(c)
	require.Equal(t, http.StatusOK, w.Code)

	c, w = newHexWorkspaceReportContext(http.MethodGet, "/api/v1/hex/workspace/reports/"+reportID, 1, privs, "")
	c.Params = gin.Params{{Key: "reportID", Value: reportID}}
	svc.GetReport(c)
	require.Equal(t, http.StatusNotFound, w.Code)
	var deleted, audits, events int
	require.NoError(t, db.Raw("SELECT COUNT(*) FROM hex_workspace_reports WHERE id = ? AND deleted_at IS NOT NULL", reportID).Row().Scan(&deleted))
	require.NoError(t, db.Raw("SELECT COUNT(*) FROM hex_workspace_report_audit_events WHERE report_id = ? AND action = 'deleted'", reportID).Row().Scan(&audits))
	require.NoError(t, db.Raw("SELECT COUNT(*) FROM hex_workspace_report_events WHERE report_id = ? AND event_type = 'deleted'", reportID).Row().Scan(&events))
	require.Equal(t, 1, deleted)
	require.Equal(t, 1, audits)
	require.Equal(t, 1, events)
}

func TestHexWorkspaceReports_ExportIsOwnerAdminAndTenantScoped(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	seedHexWorkspaceReportRun(t, db, "tenant-a", "run-report", 1)
	svc := NewHexWorkspaceService(db, "tenant-a")
	c, w := newHexWorkspaceReportContext(http.MethodPost, "/api/v1/hex/workspace/reports", 1,
		[]string{"hex.reports.create", "hex.reports.view"}, reportCreateBody("Export report"))
	c.Request.Header.Set("Idempotency-Key", "export-key")
	svc.CreateReport(c)
	require.Equal(t, http.StatusCreated, w.Code)
	reportID := reportIDFromResponse(t, w.Body.Bytes())

	for _, format := range []struct {
		name        string
		contentType string
		content     string
	}{
		{name: "json", contentType: "application/json", content: `"title": "Export report"`},
		{name: "markdown", contentType: "text/markdown; charset=utf-8", content: "# Export report"},
		{name: "html", contentType: "text/html; charset=utf-8", content: "<h1>Export report</h1>"},
	} {
		t.Run(format.name, func(t *testing.T) {
			c, w := newHexWorkspaceReportContext(http.MethodGet,
				"/api/v1/hex/workspace/reports/"+reportID+"/export/"+format.name, 1,
				[]string{"hex.reports.view"}, "")
			c.Params = gin.Params{{Key: "reportID", Value: reportID}, {Key: "format", Value: format.name}}
			svc.ExportReport(c)
			require.Equal(t, http.StatusOK, w.Code)
			require.Equal(t, format.contentType, w.Header().Get("Content-Type"))
			require.Contains(t, w.Body.String(), format.content)
			require.Contains(t, w.Body.String(), "Reproduction is documented.")
		})
	}

	for _, actor := range []struct {
		name     string
		tenantID string
		userID   uint64
		privs    []string
	}{
		{name: "other user", tenantID: "tenant-a", userID: 2, privs: []string{"hex.reports.view"}},
		{name: "other tenant", tenantID: "tenant-b", userID: 1, privs: []string{"hex.reports.view"}},
	} {
		t.Run(actor.name, func(t *testing.T) {
			otherService := NewHexWorkspaceService(db, actor.tenantID)
			c, w := newHexWorkspaceReportContext(http.MethodGet,
				"/api/v1/hex/workspace/reports/"+reportID+"/export/json", actor.userID, actor.privs, "")
			c.Params = gin.Params{{Key: "reportID", Value: reportID}, {Key: "format", Value: "json"}}
			otherService.ExportReport(c)
			require.Equal(t, http.StatusNotFound, w.Code)
		})
	}

	c, w = newHexWorkspaceReportContext(http.MethodGet,
		"/api/v1/hex/workspace/reports/"+reportID+"/export/json", 9,
		[]string{"hex.reports.admin", "hex.reports.view"}, "")
	c.Params = gin.Params{{Key: "reportID", Value: reportID}, {Key: "format", Value: "json"}}
	svc.ExportReport(c)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), `"title": "Export report"`)
}

func TestHexWorkspaceReports_AuthRunScopeAndSecretRejection(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	seedHexWorkspaceReportRun(t, db, "tenant-a", "run-report", 1)
	svc := NewHexWorkspaceService(db, "tenant-a")

	c, w := newHexWorkspaceReportContext(http.MethodPost, "/api/v1/hex/workspace/reports", 0, nil, reportCreateBody("Unauthenticated"))
	c.Request.Header.Set("Idempotency-Key", "auth-key")
	svc.CreateReport(c)
	require.Equal(t, http.StatusForbidden, w.Code)
	require.Contains(t, w.Body.String(), "AuthRequired")

	c, w = newHexWorkspaceReportContext(http.MethodPost, "/api/v1/hex/workspace/reports", 1, []string{"flows.create"}, reportCreateBody("Wrong privilege"))
	c.Request.Header.Set("Idempotency-Key", "priv-key")
	svc.CreateReport(c)
	require.Equal(t, http.StatusForbidden, w.Code)
	require.Contains(t, w.Body.String(), "NotPermitted")

	secretBody := strings.Replace(reportCreateBody("Secret"), "Impact is documented.", "api_key=do-not-store", 1)
	c, w = newHexWorkspaceReportContext(http.MethodPost, "/api/v1/hex/workspace/reports", 1, []string{"hex.reports.create"}, secretBody)
	c.Request.Header.Set("Idempotency-Key", "secret-key")
	svc.CreateReport(c)
	require.Equal(t, http.StatusBadRequest, w.Code)

	otherTenant := NewHexWorkspaceService(db, "tenant-b")
	c, w = newHexWorkspaceReportContext(http.MethodPost, "/api/v1/hex/workspace/reports", 1, []string{"hex.reports.create"}, reportCreateBody("Wrong run"))
	c.Request.Header.Set("Idempotency-Key", "wrong-run-key")
	otherTenant.CreateReport(c)
	require.Equal(t, http.StatusNotFound, w.Code)
}

func TestHexWorkspaceReports_ResourceReplayIsTenantAndOwnerScoped(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	seedHexWorkspaceReportRun(t, db, "tenant-a", "run-report", 1)
	svc := NewHexWorkspaceService(db, "tenant-a")
	report := HexWorkspaceReport{ID: "report-a", RunID: "run-report", OwnerID: 1}
	tx := db.Begin()
	sequence, err := svc.insertReportEvent(tx, 1, 1, report, "created", "Report draft created.", `{"action":"report.created"}`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit().Error)
	require.NotZero(t, sequence)
	events := svc.reportEventsAfter(1, false, 0)
	require.Len(t, events, 1)
	require.Equal(t, "created", events[0].EventType)
	require.Empty(t, NewHexWorkspaceService(db, "tenant-b").reportEventsAfter(1, false, 0))
	require.Empty(t, svc.reportEventsAfter(1, false, sequence))
}

func TestHexWorkspaceReports_StreamDeliversReplayAndFiltersTenant(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	seedHexWorkspaceReportRun(t, db, "tenant-a", "run-report", 1)
	svc := NewHexWorkspaceService(db, "tenant-a")
	report := HexWorkspaceReport{ID: "report-stream", RunID: "run-report", OwnerID: 1}
	tx := db.Begin()
	sequence, err := svc.insertReportEvent(tx, 1, 1, report, "created", "Report draft created.", `{"action":"report.created"}`)
	require.NoError(t, err)
	require.NoError(t, tx.Commit().Error)

	gin.SetMode(gin.TestMode)
	done := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		c, _ := gin.CreateTestContext(w)
		c.Set("uid", uint64(1))
		c.Set("prm", []string{"hex.reports.view"})
		c.Request = r
		svc.StreamResourceEvents(c)
	}))
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/api/v1/hex/workspace/events/stream", nil)
	require.NoError(t, err)
	request.Header.Set("Last-Event-ID", "0")
	response, err := server.Client().Do(request)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)
	reader := bufio.NewReader(response.Body)
	var stream strings.Builder
	for !strings.Contains(stream.String(), `"resourceId":"report-stream"`) {
		line, readErr := reader.ReadString('\n')
		stream.WriteString(line)
		if readErr != nil {
			response.Body.Close()
			t.Fatalf("read report SSE replay: %v", readErr)
		}
	}
	require.Contains(t, stream.String(), "workspace.report.created")
	require.Contains(t, stream.String(), `"resourceId":"report-stream"`)
	require.NoError(t, response.Body.Close())
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("timed out cancelling report SSE stream")
	}
	require.NotZero(t, sequence)

	other := NewHexWorkspaceService(db, "tenant-b")
	require.Empty(t, other.reportEventsAfter(1, false, 0))
}
