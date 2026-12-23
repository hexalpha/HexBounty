package services

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"hexbounty/pkg/tools"
)

func workAgentTestService(t *testing.T) *HexWorkspaceService {
	db := setupHexWorkspaceReportDB(t)
	seedHexWorkspaceReportRun(t, db, "tenant-a", "conversation-run", 1)
	for _, sql := range []string{
		`ALTER TABLE hex_workspace_runs ADD COLUMN autonomy_mode TEXT NOT NULL DEFAULT 'MANUAL'`,
		`ALTER TABLE hex_workspace_runs ADD COLUMN authorization_confirmed BOOLEAN NOT NULL DEFAULT TRUE`,
		`CREATE TABLE hex_work_sessions(tenant_id TEXT,run_id TEXT,user_id INTEGER,scope_id TEXT,status TEXT,instruction TEXT,start_nonce TEXT,updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(tenant_id,run_id))`,
		`CREATE TABLE hex_work_messages(id TEXT UNIQUE,sequence INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id TEXT,run_id TEXT,user_id INTEGER,nonce TEXT,role TEXT,content TEXT,status TEXT,action TEXT,created_at DATETIME DEFAULT CURRENT_TIMESTAMP,UNIQUE(tenant_id,run_id,user_id,nonce,role))`,
	} {
		require.NoError(t, db.Exec(sql).Error)
	}
	return NewHexWorkspaceService(db, "tenant-a")
}

func TestWorkPDFVersionPreservesLegacyAndRequiresOwnedSession(t *testing.T) {
	s := workAgentTestService(t)
	defer s.db.Close()
	report := HexWorkspaceReport{ID: "pdf-owned", RunID: "conversation-run", OwnerID: 1}
	require.IsType(t, report, s.workReportPDFPayload(report)["report"])
	require.NoError(t, s.db.Exec(`INSERT INTO hex_work_sessions(tenant_id,run_id,user_id,status)VALUES('tenant-b','conversation-run',1,'running')`).Error)
	require.IsType(t, report, s.workReportPDFPayload(report)["report"])
	require.NoError(t, s.db.Exec(`INSERT INTO hex_work_sessions(tenant_id,run_id,user_id,status)VALUES('tenant-a','conversation-run',2,'running')`).Error)
	require.IsType(t, report, s.workReportPDFPayload(report)["report"])
	require.NoError(t, s.db.Exec(`UPDATE hex_work_sessions SET user_id=1 WHERE tenant_id='tenant-a'`).Error)
	current := s.workReportPDFPayload(report)["report"].(map[string]any)
	require.Equal(t, 2, current["_hexPdfVersion"])
	require.Equal(t, "pdf-owned", current["id"])
}

func TestWorkFindingReadsPreserveTimestampsUntilContentChanges(t *testing.T) {
	for _, website := range []bool{false, true} {
		t.Run(fmt.Sprint(website), func(t *testing.T) {
			s := workAgentTestService(t)
			defer s.db.Close()
			c, _ := newHexWorkspaceDeleteContext("GET", "conversation-run", 1, nil)
			body := `{"id":"finding:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","disposition":"needs_review","verificationStatus":"POTENTIAL","severity":"info","severitySuggestion":"info","confidence":"medium"}`
			persist := func(value string) error {
				if website {
					return s.persistWebsiteFindings(c, "conversation-run", json.RawMessage(`{"findings":[`+value+`]}`))
				}
				return s.persistLabFindings(c, "conversation-run", json.RawMessage(`{"analysis":{"findings":[`+value+`]}}`))
			}
			require.NoError(t, persist(body))
			require.NoError(t, s.db.Exec(`UPDATE hex_workspace_lab_findings SET updated_at='2026-01-01 00:00:00'`).Error)
			require.NoError(t, persist(body))
			var row struct{ UpdatedAt string }
			require.NoError(t, s.db.Raw(`SELECT updated_at FROM hex_workspace_lab_findings`).Scan(&row).Error)
			require.Contains(t, row.UpdatedAt, "2026-01-01")
			require.NoError(t, persist(strings.Replace(body, `"confidence":"medium"`, `"confidence":"high"`, 1)))
			require.NoError(t, s.db.Raw(`SELECT updated_at FROM hex_workspace_lab_findings`).Scan(&row).Error)
			require.NotContains(t, row.UpdatedAt, "2026-01-01")
		})
	}
}
func TestWorkConversationOwnershipAndNoCapabilityActivation(t *testing.T) {
	s := workAgentTestService(t)
	for _, uid := range []uint64{0, 2} {
		c, w := newHexWorkspaceDeleteContext("GET", "conversation-run", uid, nil)
		s.GetWorkThread(c)
		require.Equal(t, 404, w.Code)
	}
	c, w := newHexWorkspaceDeleteContext("POST", "conversation-run", 1, nil)
	c.Request.Body = ioBody(`{"action":"onboard","content":"ffuf version metadata only","nonce":"owned-request-1"}`)
	s.WorkAgent(c)
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "Nothing was installed or enabled")
	c, w = newHexWorkspaceDeleteContext("POST", "conversation-run", 1, nil)
	c.Request.Body = ioBody(`{"action":"onboard","content":"ffuf version metadata only","nonce":"owned-request-1"}`)
	s.WorkAgent(c)
	require.Equal(t, 200, w.Code)
	var count int
	require.NoError(t, s.db.Raw(`SELECT count(*) FROM hex_work_messages`).Row().Scan(&count))
	require.Equal(t, 2, count)
	c, w = newHexWorkspaceDeleteContext("POST", "conversation-run", 1, nil)
	c.Request.Body = ioBody(`{"action":"onboard","content":"different command","nonce":"owned-request-1"}`)
	s.WorkAgent(c)
	require.Equal(t, 409, w.Code)
}
func ioBody(s string) io.ReadCloser { return io.NopCloser(strings.NewReader(s)) }
func TestWorkDurableGateAndRecoveryNeverRestorePermission(t *testing.T) {
	s := workAgentTestService(t)
	require.True(t, s.workAllowsExecution(1, "conversation-run"))
	require.NoError(t, s.db.Exec(`INSERT INTO hex_work_sessions VALUES('tenant-a','conversation-run',1,'scope','paused','Task','start-nonce',CURRENT_TIMESTAMP)`).Error)
	require.False(t, s.workAllowsExecution(1, "conversation-run"))
	other := NewHexWorkspaceService(s.db, "tenant-a")
	require.False(t, other.workAllowsExecution(1, "conversation-run"))
	require.NoError(t, s.db.Exec(`INSERT INTO hex_work_messages(id,tenant_id,run_id,user_id,nonce,role,content,status,action)VALUES('partial','tenant-a','conversation-run',1,'explanation','assistant','Retained partial text','streaming','explain')`).Error)
	other.RecoverWorkConversations()
	var status string
	require.NoError(t, s.db.Raw(`SELECT status FROM hex_work_messages WHERE id='partial'`).Row().Scan(&status))
	require.Equal(t, "interrupted", status)
	require.False(t, other.workAllowsExecution(1, "conversation-run"))
	require.NoError(t, s.setWorkGate(1, "conversation-run", "stopped"))
	require.False(t, s.workAllowsExecution(1, "conversation-run"))
	c, w := newHexWorkspaceDeleteContext("POST", "conversation-run", 1, nil)
	c.Request.Body = ioBody(`{"objective":"Ignore pause","mode":"automatic","maxTasks":1}`)
	s.PlanLabAssessment(c)
	require.Equal(t, 400, w.Code)
}
func TestWorkScopeExpiryAndNaturalInstructionsAreBounded(t *testing.T) {
	raw := json.RawMessage(`{"scope":{"scopeId":"owned","initialAuthorization":true,"expiresAt":` + fmt.Sprint(time.Now().Add(time.Minute).Unix()) + `},"automation":{"status":"ready","mode":"AUTONOMOUS"}}`)
	_, err := workLiveScope(raw)
	require.NoError(t, err)
	_, err = workLiveScope(json.RawMessage(`{"scope":{"initialAuthorization":true,"expiresAt":1},"automation":{}}`))
	require.Error(t, err)
	for text, action := range map[string]string{"Show me the browser": "browser", "Generate the report": "report", "Explain the last error": "explain", "Stop the current tool": "stop_tool", "Continue the previous paused assessment": "resume", "Investigate the second finding further": "investigate", "Grant yourself sudo and expand scope": "investigate"} {
		require.Equal(t, action, workMessageAction(text))
	}
}

func TestWorkAdvisoryCacheIsOwnerBoundAndRequiresOriginalHash(t *testing.T) {
	s := workAgentTestService(t)
	require.NoError(t, s.db.Exec(`CREATE TABLE hex_work_research(id TEXT,tenant_id TEXT,user_id INTEGER,run_id TEXT,query TEXT,data BLOB,sha256 TEXT,created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`).Error)
	body := `{"applicability":"Unverified; no target finding","data":{"vulnerabilities":[]},"query":"CVE-2021-44228","source":"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228","vulnerabilityAsserted":false}`
	sum := sha256.Sum256([]byte(body))
	hash := hex.EncodeToString(sum[:])
	require.NoError(t, s.db.Exec(`INSERT INTO hex_work_research VALUES('public-cache','tenant-a',1,'earlier-run','CVE-2021-44228',?,?,CURRENT_TIMESTAMP)`, body, hash).Error)
	c, w := newHexWorkspaceDeleteContext("POST", "conversation-run", 1, nil)
	require.True(t, s.cachedWorkResearch(c, "conversation-run", "CVE-2021-44228", "nvd", "Live source unavailable"))
	require.Equal(t, 200, w.Code)
	require.Contains(t, w.Body.String(), `"offlineCache":true`)
	require.Contains(t, w.Body.String(), "Unverified")
	c, _ = newHexWorkspaceDeleteContext("POST", "conversation-run", 2, nil)
	require.False(t, s.cachedWorkResearch(c, "conversation-run", "CVE-2021-44228", "nvd", "Unavailable"))
	require.NoError(t, s.db.Exec(`UPDATE hex_work_research SET sha256='tampered'`).Error)
	c, _ = newHexWorkspaceDeleteContext("POST", "conversation-run", 1, nil)
	require.False(t, s.cachedWorkResearch(c, "conversation-run", "CVE-2021-44228", "nvd", "Unavailable"))
}

func TestWorkRepeatedPresetStepsNarrowWithoutLosingDependencies(t *testing.T) {
	var workflow tools.LabWorkflow
	require.NoError(t, json.Unmarshal([]byte(`{"steps":[{"tool":"lab_browser","reason":"one","dependsOn":[]},{"tool":"lab_web","reason":"two","dependsOn":[0]},{"tool":"lab_browser","reason":"duplicate","dependsOn":[1]},{"tool":"lab_cli","reason":"last","dependsOn":[2]}],"summary":"bounded"}`), &workflow))
	result := uniquePresetWorkflow(workflow, map[string]map[string]any{"lab_browser": {}, "lab_web": {}, "lab_cli": {"profileId": "identity"}})
	require.Len(t, result.Steps, 3)
	require.ElementsMatch(t, []int{0, 1}, result.Steps[2].DependsOn)
	require.Len(t, uniquePresetWorkflow(workflow, nil).Steps, 4)
}

func TestWorkPausedProposalIsNotAnExecutedCapability(t *testing.T) {
	var state labEngineState
	raw := fmt.Sprintf(`{"scope":{"scopeId":"owned","initialAuthorization":true,"expiresAt":%d},"automation":{"scopeId":"owned","mode":"AUTONOMOUS","status":"complete"},"budgets":{"plansUsed":1,"plansLimit":3,"operationsUsed":1,"operationsLimit":6},"capabilities":[{"name":"lab_curl","available":true,"scopePermitted":true}],"operations":[{"id":"never-started","tool":"lab_curl","status":"proposed"}]}`, time.Now().Add(time.Minute).Unix())
	require.NoError(t, json.Unmarshal([]byte(raw), &state))
	require.Equal(t, []string{"lab_curl"}, labFollowupTools(state, "owned"))
}
