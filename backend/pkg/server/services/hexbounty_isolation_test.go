package services

import (
	"fmt"
	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"net/http/httptest"
	"hexbounty/pkg/server/auth"
	"strings"
	"testing"
)

// Two isolated identities use production API-token signing/validation and caches.
// Tenant-to-service selection is server-owned in this harness; no live credentials/data.
func TestTwoAuthorizedTenantIdentitiesHTTPIDOR(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	for _, q := range []string{`ALTER TABLE hex_workspace_runs ADD COLUMN authorization_confirmed BOOLEAN NOT NULL DEFAULT TRUE`, `ALTER TABLE hex_workspace_runs ADD COLUMN autonomy_mode TEXT NOT NULL DEFAULT 'MANUAL'`, `CREATE TABLE hex_workspace_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id TEXT,run_id TEXT,user_id INTEGER,event_type TEXT,phase TEXT,severity TEXT,message TEXT,stdout TEXT,stderr TEXT,payload TEXT,created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`} {
		require.NoError(t, db.Exec(q).Error)
	}
	tenants := []string{"tenant-a", "tenant-b"}
	ids := map[string]string{}
	svcs := map[string]*HexWorkspaceService{}
	for i, tenant := range tenants {
		svc := NewHexWorkspaceService(db, tenant)
		svcs[tenant] = svc
		rid := "run-" + tenant
		seedHexWorkspaceReportRun(t, db, tenant, rid, uint64(i+1))
		c, w := newHexWorkspaceReportContext("POST", "/reports", uint64(i+1), []string{"hex.reports.create", "hex.reports.view"}, strings.Replace(reportCreateBody("Private "+tenant), "run-report", rid, 1))
		c.Request.Header.Set("Idempotency-Key", "test-"+tenant)
		svc.CreateReport(c)
		require.Equal(t, 201, w.Code, w.Body.String())
		ids[tenant] = reportIDFromResponse(t, w.Body.Bytes())
	}

	tokens := map[string]string{}
	const salt = "isolated-phase572-signing-salt-never-live"
	require.NoError(t, db.Exec(`INSERT INTO privileges(role_id,name) VALUES (1,'hex.reports.view'),(1,'hex.reports.admin')`).Error)
	for i, tenant := range tenants {
		id, err := auth.GenerateTokenID()
		require.NoError(t, err)
		require.NoError(t, db.Exec(`INSERT INTO api_tokens(token_id,user_id,role_id,ttl,status) VALUES (?,?,1,3600,'active')`, id, i+1).Error)
		tokens[tenant], err = auth.MakeAPIToken(salt, auth.MakeAPITokenClaims(id, fmt.Sprintf("testhash%d", i+1), uint64(i+1), 1, 3600))
		require.NoError(t, err)
	}
	e := gin.New()
	e.Use(sessions.Sessions("isolated", cookie.NewStore([]byte("isolated-cookie-key-never-live"))))
	middleware := auth.NewAuthMiddleware("", salt, auth.NewTokenCache(db), auth.NewUserCache(db))
	e.Use(middleware.AuthTokenRequired, func(c *gin.Context) {
		uid := c.GetUint64("uid")
		if uid < 1 || uid > 2 {
			c.AbortWithStatus(403)
			return
		}
		c.Set("testTenant", tenants[uid-1])
		c.Next()
	})
	route := func(method, path string, h func(*HexWorkspaceService) gin.HandlerFunc) {
		e.Handle(method, path, func(c *gin.Context) { h(svcs[c.GetString("testTenant")])(c) })
	}
	route("GET", "/reports", func(s *HexWorkspaceService) gin.HandlerFunc { return s.ListReports })
	route("GET", "/reports/:reportID", func(s *HexWorkspaceService) gin.HandlerFunc { return s.GetReport })
	route("GET", "/reports/:reportID/export/:format", func(s *HexWorkspaceService) gin.HandlerFunc { return s.ExportReport })
	route("GET", "/runs", func(s *HexWorkspaceService) gin.HandlerFunc { return s.ListRuns })
	route("GET", "/runs/:runID", func(s *HexWorkspaceService) gin.HandlerFunc { return s.GetRun })
	route("GET", "/mcp/runs", func(s *HexWorkspaceService) gin.HandlerFunc { return s.ListRuns })
	route("GET", "/mcp/runs/:runID/events", func(s *HexWorkspaceService) gin.HandlerFunc { return s.ListEvents })
	route("POST", "/mcp/runs/:runID/executions", func(s *HexWorkspaceService) gin.HandlerFunc { return s.Execute })
	call := func(method, path, tenant string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(`{"tool":"whoami","target":"localhost"}`))
		if tenant != "" {
			r.Header.Set("Authorization", "Bearer "+tokens[tenant])
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Tenant-ID", "tenant-a")
		r.Header.Set("X-User-ID", "1")
		w := httptest.NewRecorder()
		e.ServeHTTP(w, r)
		return w
	}
	for _, tenant := range tenants {
		other := tenants[0]
		if tenant == other {
			other = tenants[1]
		}
		for _, p := range []string{"/reports/" + ids[tenant], "/runs/run-" + tenant, "/mcp/runs/run-" + tenant + "/events"} {
			require.Equal(t, 200, call("GET", p, tenant).Code, p)
		}
		for _, f := range []string{"json", "markdown", "html"} {
			require.Equal(t, 200, call("GET", "/reports/"+ids[tenant]+"/export/"+f, tenant).Code)
			require.Equal(t, 404, call("GET", "/reports/"+ids[other]+"/export/"+f, tenant).Code)
		}
		for _, p := range []string{"/reports/" + ids[other], "/runs/run-" + other, "/mcp/runs/run-" + other + "/events"} {
			require.Equal(t, 404, call("GET", p, tenant).Code, p)
		}
		require.Equal(t, 404, call("POST", "/mcp/runs/run-"+other+"/executions", tenant).Code)
		for _, p := range []string{"/reports", "/runs", "/mcp/runs"} {
			w := call("GET", p, tenant)
			require.Equal(t, 200, w.Code, w.Body.String())
			require.NotContains(t, w.Body.String(), "run-"+other)
			require.Equal(t, 403, call("GET", p, "").Code)
		}
	}
	var n int
	require.NoError(t, db.Raw(`SELECT COUNT(*) FROM hex_workspace_reports`).Row().Scan(&n))
	require.Equal(t, 2, n)
}
