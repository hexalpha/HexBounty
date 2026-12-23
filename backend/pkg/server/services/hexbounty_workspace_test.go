package services

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jinzhu/gorm"
	"github.com/stretchr/testify/require"
)

func TestHexScopeContains(t *testing.T) {
	tests := []struct {
		name    string
		target  string
		allowed []string
		want    bool
	}{
		{name: "exact hostname", target: "app.example.test", allowed: []string{"app.example.test"}, want: true},
		{name: "subdomain wildcard", target: "api.example.test", allowed: []string{"*.example.test"}, want: true},
		{name: "bare domain does not expand to subdomains", target: "api.example.test", allowed: []string{"example.test"}, want: false},
		{name: "IPv4 CIDR contains target", target: "192.0.2.14", allowed: []string{"192.0.2.0/24"}, want: true},
		{name: "IPv4 outside CIDR rejected", target: "192.0.3.14", allowed: []string{"192.0.2.0/24"}, want: false},
		{name: "sibling rejected", target: "example.test.evil.test", allowed: []string{"example.test"}, want: false},
		{name: "unrelated rejected", target: "outside.test", allowed: []string{"example.test"}, want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hexScopeContains(test.target, test.allowed); got != test.want {
				t.Fatalf("hexScopeContains(%q, %q) = %v, want %v", test.target, test.allowed, got, test.want)
			}
		})
	}
}

func TestValidateHexAsset(t *testing.T) {
	for _, value := range []string{"example.test", "*.example.test", "192.0.2.14", "192.0.2.0/24", "https://example.test/app"} {
		require.NoError(t, validateHexAsset(value), value)
	}
	for _, value := range []string{"*.192.0.2.1", "192.0.2.0/33", "2001:db8::/32", "https://user:pass@example.test", "https://example.test:8443"} {
		require.Error(t, validateHexAsset(value), value)
	}
}

func setupHexWorkspaceDeleteDB(t *testing.T) *gorm.DB {
	t.Helper()
	db := setupTestDB(t)
	for _, statement := range []string{
		`CREATE TABLE hex_workspace_runs (
			id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, user_id INTEGER NOT NULL,
			program TEXT NOT NULL, target TEXT NOT NULL, allowed_assets TEXT NOT NULL,
			excluded_assets TEXT NOT NULL, notes TEXT NOT NULL, mode TEXT NOT NULL,
			autonomy_mode TEXT NOT NULL DEFAULT 'MANUAL',
			status TEXT NOT NULL, current_phase TEXT NOT NULL, idempotency_key TEXT NOT NULL,
			created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL
		)`,
		`CREATE TABLE hex_workspace_audit_events (
			id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, run_id TEXT NOT NULL,
			user_id INTEGER NOT NULL, event_type TEXT NOT NULL, phase TEXT NOT NULL,
			severity TEXT NOT NULL, message TEXT NOT NULL, payload TEXT NOT NULL,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
	} {
		require.NoError(t, db.Exec(statement).Error)
	}
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return db
}

func seedHexWorkspaceDeleteRun(t *testing.T, db *gorm.DB, tenant, runID string, uid uint64) {
	t.Helper()
	now := time.Now().UTC()
	require.NoError(t, db.Exec(`INSERT INTO hex_workspace_runs
		(id, tenant_id, user_id, program, target, allowed_assets, excluded_assets, notes,
		 mode, status, current_phase, idempotency_key, created_at, updated_at)
		VALUES (?, ?, ?, 'temporary fixture', 'example.test', '["example.test"]', '[]',
		 'test fixture', 'read-only', 'queued', 'intake', '', ?, ?)`,
		runID, tenant, uid, now, now).Error)
}

func newHexWorkspaceDeleteContext(method, runID string, uid uint64, privs []string) (*gin.Context, *httptest.ResponseRecorder) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set("uid", uid)
	c.Set("prm", privs)
	c.Params = gin.Params{{Key: "runID", Value: runID}}
	c.Request = httptest.NewRequest(method, "/api/v1/hex/workspace/runs/"+runID, nil)
	return c, w
}

func TestHexWorkspaceDeleteRun_OwnerDeletesAndPublishesAuditEvent(t *testing.T) {
	db := setupHexWorkspaceDeleteDB(t)
	seedHexWorkspaceDeleteRun(t, db, "tenant-a", "run-owner", 1)
	svc := NewHexWorkspaceService(db, "tenant-a")

	events := make(chan HexWorkspaceEvent, 1)
	svc.subscribe("run-owner", events)
	defer svc.unsubscribe("run-owner", events)
	c, w := newHexWorkspaceDeleteContext(http.MethodDelete, "run-owner", 1, []string{"flows.delete"})
	svc.DeleteRun(c)

	require.Equal(t, http.StatusOK, w.Code)
	var runs, audits int
	require.NoError(t, db.Raw("SELECT COUNT(*) FROM hex_workspace_runs WHERE id = ?", "run-owner").Row().Scan(&runs))
	require.NoError(t, db.Raw("SELECT COUNT(*) FROM hex_workspace_audit_events WHERE tenant_id = ? AND run_id = ?", "tenant-a", "run-owner").Row().Scan(&audits))
	require.Equal(t, 0, runs)
	require.Equal(t, 1, audits)

	select {
	case event := <-events:
		require.NotZero(t, event.Sequence)
		require.Equal(t, "run-owner", event.RunID)
		require.Equal(t, "audit", event.EventType)
		require.Equal(t, "archive", event.Phase)
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for deletion SSE event")
	}
}

func TestHexWorkspaceDeleteRun_AdminCanDeleteSameTenantRun(t *testing.T) {
	db := setupHexWorkspaceDeleteDB(t)
	seedHexWorkspaceDeleteRun(t, db, "tenant-a", "run-admin", 2)
	svc := NewHexWorkspaceService(db, "tenant-a")
	c, w := newHexWorkspaceDeleteContext(http.MethodDelete, "run-admin", 1, []string{"flows.admin"})
	svc.DeleteRun(c)
	require.Equal(t, http.StatusOK, w.Code)
}

func TestHexWorkspaceDeleteRun_DeniesCrossTenantUnknownAndUnauthenticated(t *testing.T) {
	tests := []struct {
		name   string
		tenant string
		runID  string
		uid    uint64
		privs  []string
		want   int
	}{
		{name: "cross tenant", tenant: "tenant-b", runID: "run-cross", uid: 1, privs: []string{"flows.admin"}, want: http.StatusNotFound},
		{name: "unknown run", tenant: "tenant-a", runID: "missing", uid: 1, privs: []string{"flows.delete"}, want: http.StatusNotFound},
		{name: "unauthenticated", tenant: "tenant-a", runID: "run-auth", uid: 0, privs: nil, want: http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := setupHexWorkspaceDeleteDB(t)
			seedHexWorkspaceDeleteRun(t, db, "tenant-a", "run-cross", 1)
			seedHexWorkspaceDeleteRun(t, db, "tenant-a", "run-auth", 1)
			svc := NewHexWorkspaceService(db, tt.tenant)
			c, w := newHexWorkspaceDeleteContext(http.MethodDelete, tt.runID, tt.uid, tt.privs)
			svc.DeleteRun(c)
			require.Equal(t, tt.want, w.Code)
			var remaining int
			require.NoError(t, db.Raw("SELECT COUNT(*) FROM hex_workspace_runs").Row().Scan(&remaining))
			require.Equal(t, 2, remaining)
		})
	}
}

func TestHexWorkspaceCollectionListsExposeRuntimeToolInventory(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := setupHexWorkspaceReportDB(t)
	cases := []struct {
		name string
		call func(*gin.Context)
		want string
	}{
		{name: "tools", call: NewHexWorkspaceService(nil, "tenant-a").ListTools, want: `"tools":[`},
		{name: "models", call: NewHexWorkspaceService(nil, "tenant-a").ListModels, want: `"configured":true`},
		{name: "artifacts", call: NewHexWorkspaceService(db, "tenant-a").ListArtifacts, want: `"artifacts":[]`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Set("uid", uint64(1))
			tc.call(c)
			require.Equal(t, http.StatusOK, w.Code)
			require.Contains(t, w.Body.String(), tc.want)
		})
	}
}
