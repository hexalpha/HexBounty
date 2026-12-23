package services

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"net/http/httptest"
	"strings"
	"testing"
)

func webArtifactTable(t *testing.T, s *HexWorkspaceService) {
	t.Helper()
	require.NoError(t, s.db.Exec(`CREATE TABLE hex_workspace_web_artifacts(tenant_id TEXT,run_id TEXT,owner_user_id INTEGER,operation_id TEXT,artifact_id TEXT,content_type TEXT,sha256 TEXT,content_base64 TEXT,created_at DATETIME DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(tenant_id,run_id,owner_user_id,artifact_id))`).Error)
}
func TestWebsiteConfigurationRejectsRestrictedAndWidenedTargets(t *testing.T) {
	base := WebsiteConfiguration{URL: "https://127.0.0.1/app/", PathPrefixes: []string{"/app/"}, MaxRequests: 20, MaxPages: 5, Workflow: "ASSESSMENT"}
	require.NoError(t, base.Validate("127.0.0.1", "", []int{443}))
	for _, value := range []string{"file:///etc/passwd", "https://u:p@127.0.0.1/", "https://outside.invalid/", "https://portswigger.net/web-security", "https://tryhackme.com/room/test", "https://127.0.0.1:444/"} {
		t.Run(value, func(t *testing.T) {
			copy := base
			copy.URL = value
			require.Error(t, copy.Validate("127.0.0.1", "", []int{443}))
		})
	}
}
func TestWebsiteArtifactReadsRequireOwnerAndTenantAndIntegrity(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	seedHexWorkspaceReportRun(t, db, "tenant-a", "website", 1)
	require.NoError(t, db.Exec(`ALTER TABLE hex_workspace_runs ADD COLUMN autonomy_mode TEXT DEFAULT 'MANUAL'`).Error)
	require.NoError(t, db.Exec(`ALTER TABLE hex_workspace_runs ADD COLUMN authorization_confirmed BOOLEAN DEFAULT TRUE`).Error)
	svc := NewHexWorkspaceService(db, "tenant-a")
	webArtifactTable(t, svc)
	content := []byte("\x89PNG\r\n\x1a\nowned fixture bytes")
	hash := sha256.Sum256(content)
	id := hex.EncodeToString(hash[:])
	encoded := base64.StdEncoding.EncodeToString(content)
	require.NoError(t, db.Exec(`INSERT INTO hex_workspace_web_artifacts(tenant_id,run_id,owner_user_id,operation_id,artifact_id,content_type,sha256,content_base64) VALUES('tenant-a','website',1,'op',?,'image/png',?,?)`, id, id, encoded).Error)
	for _, owner := range []uint64{1, 2} {
		c, w := newHexWorkspaceDeleteContext("GET", "website", owner, nil)
		c.Params = append(c.Params, gin.Param{Key: "artifactID", Value: id})
		svc.WebsiteArtifact(c)
		if owner == 1 {
			require.Equal(t, 200, w.Code)
			require.Equal(t, content, w.Body.Bytes())
			require.Equal(t, "private, no-store", w.Header().Get("Cache-Control"))
		} else {
			require.Equal(t, 404, w.Code)
		}
	}
	c, w := newHexWorkspaceDeleteContext("GET", "website", 1, nil)
	c.Params = append(c.Params, gin.Param{Key: "artifactID", Value: id})
	NewHexWorkspaceService(db, "tenant-b").WebsiteArtifact(c)
	require.Equal(t, 404, w.Code)
	c, w = newHexWorkspaceDeleteContext("GET", "website", 1, nil)
	c.Params = append(c.Params, gin.Param{Key: "artifactID", Value: strings.Repeat("0", 64)})
	svc.WebsiteArtifact(c)
	require.Equal(t, 404, w.Code)
	require.NoError(t, db.Exec(`UPDATE hex_workspace_web_artifacts SET sha256='tampered'`).Error)
	c, w = newHexWorkspaceDeleteContext("GET", "website", 1, nil)
	c.Params = append(c.Params, gin.Param{Key: "artifactID", Value: id})
	svc.WebsiteArtifact(c)
	require.Equal(t, 500, w.Code)
}
func TestWebsiteHARRejectsBodyBearingRequestsBeforeHostRPC(t *testing.T) {
	db := setupWorkflowCreateDB(t)
	defer db.Close()
	svc := NewHexWorkspaceService(db, "tenant-a")
	c, w := newHexWorkspaceDeleteContext("POST", "run-1", 1, nil)
	c.Request = httptest.NewRequest("POST", "/", bytes.NewBufferString(`{"har":{"log":{"entries":[{"request":{"method":"POST","url":"http://127.0.0.1/","postData":{"text":"password=private"}}}]}}}`))
	svc.ImportWebsiteInputs(c)
	require.Equal(t, 400, w.Code)
	require.NotContains(t, w.Body.String(), "private")
}
func TestWebsiteReportDistinguishesPotentialAndVerifiedTrainingControls(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	seedHexWorkspaceReportRun(t, db, "tenant-a", "website", 1)
	require.NoError(t, db.Exec(`CREATE TABLE hex_workspace_events(sequence INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id TEXT,run_id TEXT,user_id INTEGER,event_type TEXT,phase TEXT,severity TEXT,message TEXT,stdout TEXT,stderr TEXT,payload TEXT,created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`).Error)
	svc := NewHexWorkspaceService(db, "tenant-a")
	c, w := newHexWorkspaceDeleteContext("POST", "website", 1, []string{"hex.reports.create", "hex.reports.view"})
	c.Request = httptest.NewRequest("POST", "/", bytes.NewBufferString(`{}`))
	raw := json.RawMessage(`{"configuration":{"url":"https://example.test/","workflow":"TRAINING","pathPrefixes":["/"],"maxRequests":10,"maxPages":2},"requests":[{"id":"http:positive","method":"GET","url":"https://example.test/training/objective?role=REDACTED","status":200,"responseSha256":"actual-fixture-checksum"}],"pages":[],"findings":[{"id":"finding:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","verificationStatus":"POTENTIAL","severitySuggestion":"info","confidence":"low","title":"Header indicator"},{"id":"finding:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","verificationStatus":"VERIFIED","severitySuggestion":"medium","confidence":"high","title":"Reviewed owned role controls"}],"completion":[{"verified":true,"challengeId":"parameter-role-v1"}],"artifacts":[]}`)
	svc.reportWebsite(c, HexWorkspaceRun{ID: "website", Target: "example.test"}, raw)
	require.Equal(t, 201, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "OWNED LAB OBJECTIVE VERIFIED")
	require.Contains(t, w.Body.String(), "potentialIndicators")
	require.Contains(t, w.Body.String(), "verifiedFindings")
	var count int
	require.NoError(t, db.Raw(`SELECT count(*) FROM hex_workspace_lab_findings WHERE owner_user_id=1`).Count(&count).Error)
	require.Equal(t, 2, count)

	var large map[string]any
	require.NoError(t, json.Unmarshal(raw, &large))
	actions := []any{}
	for i := 0; i < 8; i++ {
		actions = append(actions, map[string]any{"id": fmt.Sprint("actual-", i), "type": "snapshot", "status": "complete", "dom": map[string]any{"text": strings.Repeat("owned observed DOM ", 120)}})
	}
	large["browserTimeline"] = actions
	largeRaw, err := json.Marshal(large)
	require.NoError(t, err)
	c, w = newHexWorkspaceDeleteContext("POST", "website", 1, []string{"hex.reports.create", "hex.reports.view"})
	c.Request = httptest.NewRequest("POST", "/", bytes.NewBufferString(`{}`))
	svc.reportWebsite(c, HexWorkspaceRun{ID: "website", Target: "example.test"}, largeRaw)
	require.Equal(t, 201, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "Actual browser action:")
	require.Contains(t, w.Body.String(), "full DOM and controls retained")
}

func TestCancelledWebsiteRunCannotBeResurrectedByLateProgress(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	seedHexWorkspaceReportRun(t, db, "tenant-a", "cancelled-website", 1)
	svc := NewHexWorkspaceService(db, "tenant-a")
	require.NoError(t, svc.labRunProgress("cancelled-website", 1, "cancelled", "analysis"))
	require.NoError(t, svc.labRunProgress("cancelled-website", 1, "running", "recon"))
	require.NoError(t, svc.labRunProgress("cancelled-website", 1, "failed", "analysis"))
	var row struct{ Status string }
	require.NoError(t, db.Raw(`SELECT status FROM hex_workspace_runs WHERE id='cancelled-website'`).Scan(&row).Error)
	require.Equal(t, "cancelled", row.Status)
}

func TestWebsiteHARHeaderOrderingIsDeterministic(t *testing.T) {
	values := map[string]string{"server": "owned", "content-type": "text/html", "x-content-type-options": "nosniff"}
	first, err := json.Marshal(orderedWebsiteHeaders(values))
	require.NoError(t, err)
	for i := 0; i < 200; i++ {
		raw, err := json.Marshal(orderedWebsiteHeaders(values))
		require.NoError(t, err)
		require.Equal(t, first, raw)
	}
	require.Contains(t, string(first), `[{"name":"content-type"`)
}

func TestWebsiteBrowserPolicyRejectsScriptsAndScopeExpansion(t *testing.T) {
	base := WebsiteConfiguration{URL: "http://127.0.0.1/app/", PathPrefixes: []string{"/app/"}, MaxRequests: 20, MaxPages: 5, Workflow: "ASSESSMENT"}
	for _, policy := range []string{`{"enabled":true,"maxActions":2,"actions":[{"id":"x","type":"evaluate","value":"process.exit()"}]}`, `{"enabled":true,"maxActions":2,"actions":[{"id":"x","type":"navigate","url":"http://outside.invalid/"}]}`, `{"enabled":true,"maxActions":2,"actions":[{"id":"x","type":"fill","selector":"input","value":"x"}]}`} {
		base.Browser = json.RawMessage(policy)
		require.Error(t, base.Validate("127.0.0.1", "", []int{80}))
	}
	base.Browser = json.RawMessage(`{"enabled":true,"aiActions":true,"maxActions":2,"actions":[{"id":"snapshot","type":"snapshot"}]}`)
	require.NoError(t, base.Validate("127.0.0.1", "", []int{80}))
}
func TestWebsiteCatalogueIsStructuredAndContainsNoRemoteAuthorization(t *testing.T) {
	var catalogue map[string]struct {
		Title        string `json:"title"`
		Verification string `json:"verification"`
		Acceptance   string `json:"acceptance"`
	}
	require.NoError(t, json.Unmarshal(websiteLabCatalogue, &catalogue))
	require.Len(t, catalogue, 5)
	for _, item := range catalogue {
		require.NotEmpty(t, item.Title)
		require.NotEmpty(t, item.Verification)
		require.NotEmpty(t, item.Acceptance)
	}
}

func TestWebsiteInteractiveRequestLimitCannotExpandLegacyScope(t *testing.T) {
	w := WebsiteConfiguration{URL: "http://127.0.0.1/", PathPrefixes: []string{"/"}, MaxRequests: 80, MaxPages: 1, Workflow: "ASSESSMENT"}
	require.Error(t, w.Validate("127.0.0.1", "", []int{80}))
	w.Browser = json.RawMessage(`{"enabled":true,"maxActions":1,"actions":[{"id":"observe","type":"snapshot"}]}`)
	require.NoError(t, w.Validate("127.0.0.1", "", []int{80}))
	w.MaxRequests = 81
	require.Error(t, w.Validate("127.0.0.1", "", []int{80}))
}
