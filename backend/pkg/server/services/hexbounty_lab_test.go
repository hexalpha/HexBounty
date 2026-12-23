package services

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"hexbounty/pkg/tools"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestLabMutationsRejectIDORBeforeHostRPC(t *testing.T) {
	db := setupWorkflowCreateDB(t)
	defer db.Close()
	svc := NewHexWorkspaceService(db, "tenant-a")
	handlers := []func(*gin.Context){svc.OperatorTerminal, svc.LabStatus, svc.RegisterLab, svc.ProposeLabOperation, svc.ApproveLabOperation, svc.ExecuteLabOperation, svc.CancelLabOperation, svc.PlanLabAssessment, svc.VerifyLabObservation, svc.ReviewLabObservation, svc.CancelLabPlan, svc.RevokeLabScope, svc.ReviewLabFinding, svc.ReportLabAssessment, svc.RecoverLabOperation, svc.ControlLabAssessment, svc.LaunchLabOperation, svc.ImportWebsiteInputs, svc.ReviewWebsiteFinding, svc.WebsiteArtifact, svc.ExportWebsiteHAR, svc.WebsiteHint}
	for _, handler := range handlers {
		c, w := newHexWorkspaceDeleteContext("POST", "run-1", 2, nil)
		handler(c)
		require.Equal(t, 404, w.Code)
		other := NewHexWorkspaceService(db, "tenant-b")
		c, w = newHexWorkspaceDeleteContext("GET", "run-1", 1, nil)
		other.LabStatus(c)
		require.Equal(t, 404, w.Code)
	}
}
func TestLabRegistrationCannotWidenRunScope(t *testing.T) {
	db := setupWorkflowCreateDB(t)
	defer db.Close()
	svc := NewHexWorkspaceService(db, "tenant-a")
	c, w := newHexWorkspaceDeleteContext("POST", "run-1", 1, nil)
	c.Request = httptest.NewRequest("POST", "/", bytes.NewBufferString(`{"targetIp":"10.129.1.2","platform":"htb","aiAuthorized":true,"assignmentConfirmed":true}`))
	c.Request.Header.Set("Content-Type", "application/json")
	svc.RegisterLab(c)
	require.NotEqual(t, 201, w.Code)
	c, w = newHexWorkspaceDeleteContext("POST", "run-1", 1, nil)
	c.Request = httptest.NewRequest("POST", "/", bytes.NewBufferString(`{"tool":"lab_nmap","shell":"id"}`))
	svc.ProposeLabOperation(c)
	require.Equal(t, 400, w.Code)
}

// Opt-in integration: real local Heretic and real Curl on an owned loopback
// fixture via authenticated TLS MCP. All backend records live only in SQLite.
func TestLabRealLocalHereticEvidenceReportPipeline(t *testing.T) {
	if os.Getenv("HEXB_TEST_LAB_PIPELINE") != "1" {
		t.Skip("opt-in local isolated integration")
	}
	dir := t.TempDir()
	for name, content := range map[string]string{"token": "isolated-local-lab-fixture-token-never-used-live-123456", "audit": ""} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0600))
	}
	cmd := exec.Command("/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-keyout", filepath.Join(dir, "key.pem"), "-out", filepath.Join(dir, "cert.pem"), "-subj", "/CN=Isolated lab fixture", "-addext", "subjectAltName=IP:127.0.0.1", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign")
	require.NoError(t, cmd.Run())
	script, err := filepath.Abs("../../../../integrations/hexbounty-kali-host-agent/fixture_server.py")
	require.NoError(t, err)
	child := exec.Command("/usr/bin/python3", script, dir)
	output, err := child.StdoutPipe()
	require.NoError(t, err)
	stderrFile, err := os.OpenFile(filepath.Join(dir, "stderr.log"), os.O_CREATE|os.O_WRONLY, 0600)
	require.NoError(t, err)
	t.Cleanup(func() { _ = stderrFile.Close() })
	child.Stderr = stderrFile
	stderrText := func() string { b, _ := os.ReadFile(filepath.Join(dir, "stderr.log")); return string(b) }
	require.NoError(t, child.Start())
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	ready := make(chan string, 1)
	go func() {
		scan := bufio.NewScanner(output)
		if scan.Scan() {
			ready <- scan.Text()
		} else {
			ready <- ""
		}
	}()
	var line string
	select {
	case line = <-ready:
	case <-time.After(10 * time.Second):
		t.Fatal("isolated host fixture startup deadline")
	}
	var ports struct {
		Agent int `json:"agentPort"`
		HTTP  int `json:"httpPort"`
	}
	require.NoError(t, json.Unmarshal([]byte(line), &ports), stderrText())
	t.Setenv("HEXB_KALI_MCP_URL", "https://127.0.0.1:"+strconv.Itoa(ports.Agent))
	t.Setenv("HEXB_KALI_MCP_SOCKET", "")
	t.Setenv("HEXB_KALI_MCP_TOKEN_FILE", filepath.Join(dir, "token"))
	t.Setenv("HEXB_KALI_MCP_CA_FILE", filepath.Join(dir, "cert.pem"))
	t.Setenv("HEXB_OLLAMA_VIA_KALI_MCP", "true")
	db := setupHexWorkspaceReportDB(t)
	for _, sql := range []string{`ALTER TABLE hex_workspace_runs ADD COLUMN authorization_confirmed BOOLEAN NOT NULL DEFAULT TRUE`, `ALTER TABLE hex_workspace_runs ADD COLUMN autonomy_mode TEXT NOT NULL DEFAULT 'MANUAL'`, `CREATE TABLE hex_workspace_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id TEXT,run_id TEXT,user_id INTEGER,event_type TEXT,phase TEXT,severity TEXT,message TEXT,stdout TEXT,stderr TEXT,payload TEXT,created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`} {
		require.NoError(t, db.Exec(sql).Error)
	}
	seedHexWorkspaceReportRun(t, db, "isolated-lab", "run-report", 1)
	require.NoError(t, db.Exec(`UPDATE hex_workspace_runs SET target='127.0.0.1',allowed_assets='["127.0.0.1"]'`).Error)
	svc := NewHexWorkspaceService(db, "isolated-lab")
	call := func(handler func(*gin.Context), body any, oid string) (int, json.RawMessage) {
		b, _ := json.Marshal(body)
		c, w := newHexWorkspaceDeleteContext("POST", "run-report", 1, []string{"hex.reports.create", "hex.reports.view"})
		c.Params = append(c.Params, gin.Param{Key: "operationID", Value: oid})
		c.Request = httptest.NewRequest("POST", "/", bytes.NewReader(b))
		c.Request.Header.Set("Content-Type", "application/json")
		handler(c)
		var envelope struct {
			Data json.RawMessage `json:"data"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &envelope)
		require.NotEqual(t, 500, w.Code, w.Body.String())
		return w.Code, envelope.Data
	}
	code, _ := call(svc.RegisterLab, map[string]any{"platform": "isolated-fixture", "machine": "Owned loopback fixture", "targetIp": "127.0.0.1", "ports": []int{ports.HTTP}, "expiresAt": time.Now().Add(10 * time.Minute).Unix(), "vpnInterface": "lo", "permissionReference": "operator:isolated-owned-fixture", "aiAuthorized": true, "assignmentConfirmed": true}, "")
	require.Equal(t, 201, code, stderrText())
	code, raw := call(svc.PlanLabAssessment, map[string]any{"maxTasks": 1, "objective": "Use lab_curl to inspect HTTP headers on the owned loopback fixture. No external destination is authorized."}, "")
	require.Equal(t, 202, code, stderrText())
	var pending struct {
		PlanID string `json:"planId"`
	}
	require.NoError(t, json.Unmarshal(raw, &pending))
	deadline := time.Now().Add(270 * time.Second) // 240s model bound plus persistence/transport margin.
	for time.Now().Before(deadline) {
		status, err := tools.CallKaliLab(context.Background(), "lab_status", map[string]any{"identity": map[string]any{"tenant": "isolated-lab", "runId": "run-report", "ownerId": 1}}, "")
		require.NoError(t, err)
		var state struct {
			Plans []struct {
				ID     string          `json:"id"`
				Status string          `json:"status"`
				Data   json.RawMessage `json:"data"`
			} `json:"plans"`
		}
		require.NoError(t, json.Unmarshal(status, &state))
		done := false
		for _, item := range state.Plans {
			if item.ID == pending.PlanID && item.Status != "running" {
				require.Equal(t, "complete", item.Status)
				raw = item.Data
				done = true
			}
		}
		if done {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	var plan struct {
		Plan struct {
			Tool   string `json:"tool"`
			Prompt int    `json:"promptTokens"`
			Output int    `json:"outputTokens"`
		} `json:"plan"`
	}
	require.NoError(t, json.Unmarshal(raw, &plan))
	require.Equal(t, "lab_curl", plan.Plan.Tool)

	var planned struct {
		Proposal struct {
			ID          string `json:"id"`
			Fingerprint string `json:"fingerprint"`
		} `json:"proposal"`
	}
	require.NoError(t, json.Unmarshal(raw, &planned))
	op := planned.Proposal
	require.NotEmpty(t, op.ID, "real model plan must queue a pending operator proposal")
	code, _ = call(svc.ExecuteLabOperation, nil, op.ID)
	require.NotEqual(t, 200, code, "model selection must not authorize execution")
	code, _ = call(svc.ApproveLabOperation, map[string]string{"fingerprint": op.Fingerprint}, op.ID)
	require.Equal(t, 200, code)
	code, raw = call(svc.ExecuteLabOperation, nil, op.ID)
	require.Equal(t, 200, code)
	var result struct {
		Status   string `json:"status"`
		Replayed bool   `json:"replayed"`
		Result   struct {
			Stdout   string `json:"stdout"`
			Evidence string `json:"evidenceId"`
			SHA      string `json:"sha256"`
			Exit     int    `json:"exitCode"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(raw, &result))
	require.Equal(t, "complete", result.Status)
	require.Equal(t, 0, result.Result.Exit)
	require.Contains(t, result.Result.Stdout, "200 OK")
	require.NotContains(t, result.Result.Stdout, "Set-Cookie: fixture-only")
	require.NotEmpty(t, result.Result.SHA)
	code, raw = call(svc.ExecuteLabOperation, nil, op.ID)
	require.Equal(t, 200, code)
	require.NoError(t, json.Unmarshal(raw, &result))
	require.True(t, result.Replayed)
	code, _ = call(svc.VerifyLabObservation, nil, op.ID)
	require.Equal(t, 200, code)
	code, raw = call(svc.ReportLabAssessment, nil, "")
	require.Equal(t, 201, code)
	var report struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(raw, &report))
	require.NotEmpty(t, report.ID)
	for _, format := range []string{"json", "markdown", "html"} {
		c, w := newHexWorkspaceReportContext("GET", "/", 1, []string{"hex.reports.view"}, "")
		c.Params = gin.Params{{Key: "reportID", Value: report.ID}, {Key: "format", Value: format}}
		svc.ExportReport(c)
		require.Equal(t, 200, w.Code)
		require.Contains(t, w.Body.String(), result.Result.Evidence)
		if dest := os.Getenv("HEXB_LAB_TEST_EVIDENCE_FILE"); dest != "" {
			extension := format
			if extension == "markdown" {
				extension = "md"
			}
			require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(dest), "phase59-isolated-report."+extension), w.Body.Bytes(), 0600))
		}
	}
	t.Logf("ISOLATED ONLY: actual Heretic tokens=%d, tool=%s, evidence=%s, report=%s, three exports passed", plan.Plan.Prompt+plan.Plan.Output, plan.Plan.Tool, result.Result.Evidence, report.ID)
	if dest := os.Getenv("HEXB_LAB_TEST_EVIDENCE_FILE"); dest != "" {
		summary := map[string]any{"harnessExecutionId": os.Getenv("HEXB_HARNESS_EXECUTION_ID"), "environment": "isolated-owned-loopback-not-online", "targetIp": "127.0.0.1", "httpPort": ports.HTTP, "tool": plan.Plan.Tool, "exitCode": result.Result.Exit, "evidenceId": result.Result.Evidence, "reportId": report.ID, "modelTokens": plan.Plan.Prompt + plan.Plan.Output, "reportExports": 3}
		data, _ := json.MarshalIndent(summary, "", "  ")
		require.NoError(t, os.WriteFile(dest, append(data, '\n'), 0600))
	}
}

func TestLabLedgerIdempotentAndTenantBound(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	svc := NewHexWorkspaceService(db, "tenant-a")
	c, _ := newHexWorkspaceDeleteContext("POST", "run-1", 1, nil)
	raw := json.RawMessage(`{"id":"op-one","status":"complete","result":{"stdout":"Actual retained evidence","exitCode":0}}`)
	require.NoError(t, svc.persistLabOperation(c, "run-1", raw))
	require.NoError(t, svc.persistLabOperation(c, "run-1", raw))
	var count int
	require.NoError(t, db.Raw(`SELECT count(*) FROM hex_workspace_lab_executions WHERE tenant_id='tenant-a' AND owner_user_id=1`).Count(&count).Error)
	require.Equal(t, 1, count)
	require.NoError(t, db.Raw(`SELECT count(*) FROM hex_workspace_lab_executions WHERE tenant_id='tenant-b'`).Count(&count).Error)
	require.Equal(t, 0, count)
}

func TestLabFindingsPersistAndLedgerCannotRegress(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	svc := NewHexWorkspaceService(db, "tenant-findings")
	c, _ := newHexWorkspaceDeleteContext("POST", "owned", 1, nil)
	raw := json.RawMessage(`{"analysis":{"findings":[{"id":"finding:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","disposition":"needs_review","severity":"info","confidence":"medium","evidenceIds":["lab-evidence:actual"]}]}}`)
	require.NoError(t, svc.persistLabFindings(c, "owned", raw))
	require.NoError(t, svc.persistLabFindings(c, "owned", raw))
	var count int
	require.NoError(t, db.Raw(`SELECT count(*) FROM hex_workspace_lab_findings WHERE tenant_id='tenant-findings'`).Count(&count).Error)
	require.Equal(t, 1, count)
	complete := json.RawMessage(`{"id":"actual","status":"complete","evidenceIntegrityValid":true,"result":{"stdout":"Complete persisted output"}}`)
	require.NoError(t, svc.persistLabOperation(c, "owned", complete))
	require.NoError(t, svc.persistLabOperation(c, "owned", json.RawMessage(`{"id":"actual","status":"running","result":{"stdout":"old partial"}}`)))
	var row struct {
		Status string
		Result string
	}
	require.NoError(t, db.Raw(`SELECT status,result FROM hex_workspace_lab_executions WHERE operation_id='actual'`).Scan(&row).Error)
	require.Equal(t, "complete", row.Status)
	require.Contains(t, row.Result, "Complete persisted output")
	require.Error(t, svc.persistLabOperation(c, "owned", json.RawMessage(`{"id":"bad","status":"complete","evidenceIntegrityValid":false,"result":{}}`)))
}

func TestLabRegistrationRejectsAdditionalUnapprovedDomain(t *testing.T) {
	db := setupWorkflowCreateDB(t)
	defer db.Close()
	svc := NewHexWorkspaceService(db, "tenant-a")
	c, w := newHexWorkspaceDeleteContext("POST", "run-1", 1, nil)
	c.Request = httptest.NewRequest("POST", "/", bytes.NewBufferString(`{"platform":"LOCAL_LAB","targetIp":"127.0.0.1","targetDomain":"outside.invalid","aiAuthorized":true,"assignmentConfirmed":true}`))
	c.Request.Header.Set("Content-Type", "application/json")
	svc.RegisterLab(c)
	require.Equal(t, 422, w.Code)
}

func TestLabRecoveryRequiresExplicitOperatorAction(t *testing.T) {
	db := setupWorkflowCreateDB(t)
	defer db.Close()
	svc := NewHexWorkspaceService(db, "tenant-a")
	for _, body := range []string{`{"action":"execute","note":"Do not rerun"}`, `{"action":"close_unknown","note":"short"}`, `{"action":"inspect","note":"Inspect uncertain state","shell":"id"}`} {
		c, w := newHexWorkspaceDeleteContext("POST", "run-1", 1, nil)
		c.Request = httptest.NewRequest("POST", "/", bytes.NewBufferString(body))
		c.Request.Header.Set("Content-Type", "application/json")
		svc.RecoverLabOperation(c)
		require.Equal(t, 400, w.Code)
	}
}

func TestLabClosedInterruptionCannotRegressLedger(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	defer db.Close()
	svc := NewHexWorkspaceService(db, "tenant-recovery")
	c, _ := newHexWorkspaceDeleteContext("POST", "owned", 1, nil)
	require.NoError(t, svc.persistLabOperation(c, "owned", json.RawMessage(`{"id":"interrupted-job","status":"interrupted","result":{"stdout":"retained partial output"},"recovery":{"outcome":"unknown"}}`)))
	require.NoError(t, svc.persistLabOperation(c, "owned", json.RawMessage(`{"id":"interrupted-job","status":"running","result":{"stdout":"stale"}}`)))
	require.NoError(t, svc.persistLabOperation(c, "owned", json.RawMessage(`{"id":"interrupted-job","status":"needs_review","result":{"stdout":"stale review snapshot"}}`)))
	var row struct {
		Status string
		Result string
	}
	require.NoError(t, db.Raw(`SELECT status,result FROM hex_workspace_lab_executions WHERE operation_id='interrupted-job'`).Scan(&row).Error)
	require.Equal(t, "interrupted", row.Status)
	require.Contains(t, row.Result, "retained partial output")
}

func TestLabDatabaseOutageNeverRedispatchesHostClaim(t *testing.T) {
	for _, phase := range []string{"before_dispatch", "after_dispatch", "closed_database"} {
		t.Run(phase, func(t *testing.T) {
			db := setupHexWorkspaceReportDB(t)
			defer db.Close()
			seedHexWorkspaceReportRun(t, db, "fault-tenant", "fault-run", 1)
			require.NoError(t, db.Exec(`ALTER TABLE hex_workspace_runs ADD COLUMN autonomy_mode TEXT NOT NULL DEFAULT 'MANUAL'`).Error)
			require.NoError(t, db.Exec(`ALTER TABLE hex_workspace_runs ADD COLUMN authorization_confirmed BOOLEAN NOT NULL DEFAULT TRUE`).Error)
			var requests atomic.Int32
			var executions atomic.Int32
			var completed atomic.Bool
			failLedger := func() {
				require.NoError(t, db.Exec(`CREATE TRIGGER ledger_outage BEFORE INSERT ON hex_workspace_lab_executions BEGIN SELECT RAISE(FAIL,'injected database write outage'); END;`).Error)
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Header.Get("Authorization") != "Bearer isolated-fault-injection-token-fixture" {
					w.WriteHeader(403)
					return
				}
				var q struct {
					ID     string `json:"id"`
					Method string `json:"method"`
					Params struct {
						Name string `json:"name"`
					} `json:"params"`
				}
				if json.NewDecoder(r.Body).Decode(&q) != nil {
					w.WriteHeader(400)
					return
				}
				var result any = map[string]any{}
				switch q.Method {
				case "initialize":
					result = map[string]any{"protocolVersion": "2025-06-18"}
				case "tools/list":
					result = map[string]any{"tools": []map[string]string{{"name": "lab_result"}, {"name": "lab_execute"}}}
				case "tools/call":
					op := `{"id":"fault-op","status":"approved","result":null}`
					if q.Params.Name == "lab_execute" {
						replayed := completed.Swap(true)
						if !replayed {
							executions.Add(1)
							if phase == "after_dispatch" {
								failLedger()
							}
						}
						op = `{"id":"fault-op","status":"complete","replayed":true,"result":{"stdout":"isolated retained host evidence"}}`
					} else if completed.Load() {
						op = `{"id":"fault-op","status":"complete","result":{"stdout":"isolated retained host evidence"}}`
					}
					result = map[string]any{"content": []map[string]string{{"type": "text", "text": op}}}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": result})
			}))
			defer server.Close()
			dir := t.TempDir()
			ca := filepath.Join(dir, "ca.pem")
			token := filepath.Join(dir, "token")
			require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
			require.NoError(t, os.WriteFile(token, []byte("isolated-fault-injection-token-fixture"), 0600))
			t.Setenv("HEXB_KALI_MCP_URL", server.URL)
			t.Setenv("HEXB_KALI_MCP_SOCKET", "")
			t.Setenv("HEXB_KALI_MCP_CA_FILE", ca)
			t.Setenv("HEXB_KALI_MCP_TOKEN_FILE", token)
			svc := NewHexWorkspaceService(db, "fault-tenant")
			execute := func() int {
				c, w := newHexWorkspaceDeleteContext("POST", "fault-run", 1, nil)
				c.Params = append(c.Params, gin.Param{Key: "operationID", Value: "fault-op"})
				svc.ExecuteLabOperation(c)
				return w.Code
			}
			if phase == "closed_database" {
				require.NoError(t, db.Close())
				require.Equal(t, 500, execute())
				require.Equal(t, int32(0), requests.Load())
				return
			}
			if phase == "before_dispatch" {
				failLedger()
			}
			require.Equal(t, 500, execute())
			expected := int32(0)
			if phase == "after_dispatch" {
				expected = 1
			}
			require.Equal(t, expected, executions.Load())
			require.NoError(t, db.Exec(`DROP TRIGGER ledger_outage`).Error)
			if phase == "after_dispatch" {
				require.Equal(t, 200, execute())
				require.Equal(t, int32(1), executions.Load())
				var row struct{ Status, Result string }
				require.NoError(t, db.Raw(`SELECT status,result FROM hex_workspace_lab_executions WHERE operation_id='fault-op'`).Scan(&row).Error)
				require.Equal(t, "complete", row.Status)
				require.Contains(t, row.Result, "isolated retained host evidence")
			}
		})
	}
}

func TestLabScopeRevocationCancelsOnlyItsPlanning(t *testing.T) {
	db := setupWorkflowCreateDB(t)
	defer db.Close()
	svc := NewHexWorkspaceService(db, "tenant-a")
	first, cancelFirst := context.WithCancel(context.Background())
	defer cancelFirst()
	second, cancelSecond := context.WithCancel(context.Background())
	defer cancelSecond()
	other, cancelOther := context.WithCancel(context.Background())
	defer cancelOther()
	svc.executions["lab-plan:run-1:first"] = cancelFirst
	svc.executions["lab-plan:run-1:second"] = cancelSecond
	svc.executions["lab-plan:run-10:other"] = cancelOther
	svc.executions["workflow:run-1:other"] = cancelOther
	require.Equal(t, 2, svc.cancelLabPlans("run-1"))
	require.Error(t, first.Err())
	require.Error(t, second.Err())
	require.NoError(t, other.Err())
}

func TestLabArtifactInventoryTenantOwnerAndPagination(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	svc := NewHexWorkspaceService(db, "tenant-a")
	c, _ := newHexWorkspaceDeleteContext("GET", "run-1", 1, nil)
	require.NoError(t, svc.persistLabOperation(c, "run-1", json.RawMessage(`{"id":"owned","status":"complete","result":{"evidenceId":"evidence-owned","evidenceChecksum":"checksum"}}`)))
	c.Set("uid", uint64(2))
	require.NoError(t, svc.persistLabOperation(c, "run-other", json.RawMessage(`{"id":"foreign-owner","status":"complete","result":{}}`)))
	other := NewHexWorkspaceService(db, "tenant-b")
	require.NoError(t, other.persistLabOperation(c, "run-other", json.RawMessage(`{"id":"foreign-tenant","status":"complete","result":{}}`)))
	c, w := newHexWorkspaceDeleteContext("GET", "run-1", 1, nil)
	svc.ListArtifacts(c)
	require.Equal(t, 200, w.Code)
	require.Contains(t, w.Body.String(), "evidence-owned")
	require.NotContains(t, w.Body.String(), "foreign-")
	c, w = newHexWorkspaceDeleteContext("GET", "run-1", 1, nil)
	c.Request = httptest.NewRequest("GET", "/?offset=100", nil)
	svc.ListArtifacts(c)
	require.Equal(t, 200, w.Code)
	require.Contains(t, w.Body.String(), `"artifacts":[]`)
}

func TestLabDelegatedDatabaseOutageNeverRedispatchesHostClaim(t *testing.T) {
	for _, phase := range []string{"before_dispatch", "after_dispatch", "closed_database"} {
		t.Run(phase, func(t *testing.T) {
			db := setupHexWorkspaceReportDB(t)
			defer db.Close()
			seedHexWorkspaceReportRun(t, db, "fault-tenant", "fault-run", 1)
			require.NoError(t, db.Exec(`ALTER TABLE hex_workspace_runs ADD COLUMN autonomy_mode TEXT NOT NULL DEFAULT 'MANUAL'`).Error)
			require.NoError(t, db.Exec(`ALTER TABLE hex_workspace_runs ADD COLUMN authorization_confirmed BOOLEAN NOT NULL DEFAULT TRUE`).Error)
			var requests atomic.Int32
			var executions atomic.Int32
			var completed atomic.Bool
			failLedger := func() {
				require.NoError(t, db.Exec(`CREATE TRIGGER ledger_outage BEFORE INSERT ON hex_workspace_lab_executions BEGIN SELECT RAISE(FAIL,'injected database write outage'); END;`).Error)
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Header.Get("Authorization") != "Bearer isolated-fault-injection-token-fixture" {
					w.WriteHeader(403)
					return
				}
				var q struct {
					ID     string `json:"id"`
					Method string `json:"method"`
					Params struct {
						Name string `json:"name"`
					} `json:"params"`
				}
				if json.NewDecoder(r.Body).Decode(&q) != nil {
					w.WriteHeader(400)
					return
				}
				var result any = map[string]any{}
				switch q.Method {
				case "initialize":
					result = map[string]any{"protocolVersion": "2025-06-18"}
				case "tools/list":
					result = map[string]any{"tools": []map[string]string{{"name": "lab_result"}, {"name": "lab_dispatch"}}}
				case "tools/call":
					op := `{"id":"fault-op","status":"approved","result":null}`
					if q.Params.Name == "lab_dispatch" {
						replayed := completed.Swap(true)
						if !replayed {
							executions.Add(1)
							if phase == "after_dispatch" {
								failLedger()
							}
						}
						op = `{"id":"fault-op","status":"complete","replayed":true,"result":{"stdout":"isolated retained host evidence"}}`
					} else if completed.Load() {
						op = `{"id":"fault-op","status":"complete","result":{"stdout":"isolated retained host evidence"}}`
					}
					result = map[string]any{"content": []map[string]string{{"type": "text", "text": op}}}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": result})
			}))
			defer server.Close()
			dir := t.TempDir()
			ca := filepath.Join(dir, "ca.pem")
			token := filepath.Join(dir, "token")
			require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
			require.NoError(t, os.WriteFile(token, []byte("isolated-fault-injection-token-fixture"), 0600))
			t.Setenv("HEXB_KALI_MCP_URL", server.URL)
			t.Setenv("HEXB_KALI_MCP_SOCKET", "")
			t.Setenv("HEXB_KALI_MCP_CA_FILE", ca)
			t.Setenv("HEXB_KALI_MCP_TOKEN_FILE", token)
			svc := NewHexWorkspaceService(db, "fault-tenant")
			execute := func() int {
				c, w := newHexWorkspaceDeleteContext("POST", "fault-run", 1, nil)
				c.Params = append(c.Params, gin.Param{Key: "operationID", Value: "fault-op"})
				svc.LaunchLabOperation(c)
				return w.Code
			}
			if phase == "closed_database" {
				require.NoError(t, db.Close())
				require.Equal(t, 500, execute())
				require.Equal(t, int32(0), requests.Load())
				return
			}
			if phase == "before_dispatch" {
				failLedger()
			}
			require.Equal(t, 500, execute())
			expected := int32(0)
			if phase == "after_dispatch" {
				expected = 1
			}
			require.Equal(t, expected, executions.Load())
			require.NoError(t, db.Exec(`DROP TRIGGER ledger_outage`).Error)
			if phase == "after_dispatch" {
				require.Equal(t, 200, execute())
				require.Equal(t, int32(1), executions.Load())
				var row struct{ Status, Result string }
				require.NoError(t, db.Raw(`SELECT status,result FROM hex_workspace_lab_executions WHERE operation_id='fault-op'`).Scan(&row).Error)
				require.Equal(t, "complete", row.Status)
				require.Contains(t, row.Result, "isolated retained host evidence")
			}
		})
	}
}

func TestLabProgressCannotUpdateAnotherTenantOrOwner(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	seedHexWorkspaceReportRun(t, db, "tenant-a", "progress-run", 1)
	svc := NewHexWorkspaceService(db, "tenant-a")
	require.NoError(t, svc.labRunProgress("progress-run", 2, "running", "recon"))
	require.NoError(t, NewHexWorkspaceService(db, "tenant-b").labRunProgress("progress-run", 1, "running", "recon"))
	var row struct {
		Status       string
		CurrentPhase string
	}
	require.NoError(t, db.Raw(`SELECT status,current_phase FROM hex_workspace_runs WHERE id='progress-run'`).Scan(&row).Error)
	require.Equal(t, "queued", row.Status)
	require.Equal(t, "intake", row.CurrentPhase)
	require.NoError(t, svc.labRunProgress("progress-run", 1, "running", "recon"))
	require.NoError(t, db.Raw(`SELECT status,current_phase FROM hex_workspace_runs WHERE id='progress-run'`).Scan(&row).Error)
	require.Equal(t, "running", row.Status)
	require.Equal(t, "recon", row.CurrentPhase)
}

func TestLabFollowupOnlyNarrowsUnattemptedAuthorizedCapabilities(t *testing.T) {
	raw := `{"automation":{"mode":"AUTONOMOUS","status":"complete","scopeId":"owned"},"scope":{"scopeId":"owned","initialAuthorization":true,"expiresAt":` + strconv.FormatInt(time.Now().Unix()+60, 10) + `},"budgets":{"plansUsed":1,"plansLimit":3,"operationsUsed":2,"operationsLimit":8},"capabilities":[{"name":"lab_curl","available":true,"scopePermitted":true},{"name":"lab_dig","available":true,"scopePermitted":true},{"name":"lab_openssl","available":true,"scopePermitted":true},{"name":"lab_nuclei","available":true,"scopePermitted":false}],"operations":[{"tool":"lab_curl","status":"complete"},{"tool":"lab_dig","status":"failed"}]}`
	var state labEngineState
	require.NoError(t, json.Unmarshal([]byte(raw), &state))
	require.Equal(t, []string{"lab_openssl"}, labFollowupTools(state, "owned"))
	for _, restriction := range []string{"scope", "expiry", "mode", "failure", "plans", "operations", "consent"} {
		t.Run(restriction, func(t *testing.T) {
			var s labEngineState
			require.NoError(t, json.Unmarshal([]byte(raw), &s))
			switch restriction {
			case "scope":
				s.Scope.ID = "replaced"
			case "expiry":
				s.Scope.Expires = 0
			case "mode":
				s.Automation.Mode = "ASSISTED"
			case "failure":
				s.Automation.Status = "failed"
			case "plans":
				s.Budgets.PlansUsed = 3
			case "operations":
				s.Budgets.OperationsUsed = 8
			case "consent":
				s.Scope.Initial = false
			}
			require.Empty(t, labFollowupTools(s, "owned"))
		})
	}
}
