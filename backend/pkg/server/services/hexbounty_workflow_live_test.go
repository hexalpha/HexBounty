//go:build postgres

package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"hexbounty/pkg/tools"

	"github.com/jinzhu/gorm"
	_ "github.com/jinzhu/gorm/dialects/postgres"
	"github.com/stretchr/testify/require"
)

func TestHexWorkspaceService_CreateWorkflowPostgres_ResolvesReferencesInExecutionOrder(t *testing.T) {
	db := openHexWorkflowPostgres(t)
	for _, statement := range []string{
		`ALTER TABLE hex_workspace_runs ADD COLUMN user_id BIGINT NOT NULL DEFAULT 1`,
		`ALTER TABLE hex_workspace_runs ADD COLUMN program TEXT NOT NULL DEFAULT 'fixture'`,
		`ALTER TABLE hex_workspace_runs ADD COLUMN target TEXT NOT NULL DEFAULT 'localhost'`,
		`ALTER TABLE hex_workspace_runs ADD COLUMN notes TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE hex_workspace_runs ADD COLUMN mode TEXT NOT NULL DEFAULT 'read-only'`,
		`ALTER TABLE hex_workspace_runs ADD COLUMN authorization_confirmed BOOLEAN NOT NULL DEFAULT TRUE`,
		`ALTER TABLE hex_workspace_runs ADD COLUMN status TEXT NOT NULL DEFAULT 'queued'`,
		`ALTER TABLE hex_workspace_runs ADD COLUMN current_phase TEXT NOT NULL DEFAULT 'intake'`,
		`ALTER TABLE hex_workspace_runs ADD COLUMN created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`,
		`ALTER TABLE hex_workspace_runs ADD COLUMN updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`,
		`INSERT INTO hex_workspace_runs (id, tenant_id, allowed_assets, excluded_assets)
			VALUES ('run-1', 'tenant-a', '["localhost"]', '[]')`,
		`UPDATE hex_workspace_runs SET allowed_assets='["localhost"]', excluded_assets='[]' WHERE id='run-1'`,
		`CREATE TABLE hex_workspace_assessment_jobs (
			id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, run_id TEXT NOT NULL, owner_user_id BIGINT NOT NULL,
			status TEXT NOT NULL DEFAULT 'queued', report_id TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '',
			task_ids JSONB NOT NULL DEFAULT '[]'::jsonb, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,
		`CREATE TABLE hex_workspace_events (
			sequence BIGSERIAL PRIMARY KEY, tenant_id TEXT NOT NULL, run_id TEXT NOT NULL, user_id BIGINT NOT NULL,
			event_type TEXT NOT NULL, phase TEXT NOT NULL, severity TEXT NOT NULL, message TEXT NOT NULL,
			stdout TEXT NOT NULL, stderr TEXT NOT NULL, payload JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,
	} {
		require.NoError(t, db.Exec(statement).Error)
	}

	executed := make(chan string, 2)
	svc := NewHexWorkspaceService(db, "tenant-a")
	svc.workflowExecutor = func(_ context.Context, command []string) tools.AssessmentExecutionResult {
		executed <- command[0]
		return tools.AssessmentExecutionResult{ExitCode: 0}
	}
	request := `{"tasks":[{"ref":"first","action":"whoami","target":"localhost"},{"ref":"second","action":"uname","target":"localhost","depends_on":["first"]}]}`
	c, w := newHexWorkspaceDeleteContext(http.MethodPost, "run-1", 1, nil)
	c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(request))
	c.Request.Header.Set("Content-Type", "application/json")
	svc.CreateWorkflow(c)
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	var body struct {
		Data struct {
			TaskIDsByReference map[string]string `json:"taskIdsByReference"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Len(t, body.Data.TaskIDsByReference, 2)

	require.Eventually(t, func() bool {
		var count int
		require.NoError(t, db.Raw(`SELECT COUNT(*) FROM hex_workspace_workflow_tasks WHERE status='complete'`).Row().Scan(&count))
		return count == 2
	}, 5*time.Second, 20*time.Millisecond)
	var executionOrder []string
	for i := 0; i < 2; i++ {
		select {
		case command := <-executed:
			executionOrder = append(executionOrder, command)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for fixture actions")
		}
	}
	require.Equal(t, []string{"whoami", "uname"}, executionOrder)
	var storedDependency string
	require.NoError(t, db.Raw(`SELECT depends_on FROM hex_workspace_workflow_tasks WHERE id = ?`,
		body.Data.TaskIDsByReference["second"]).Row().Scan(&storedDependency))
	var dependencyIDs []string
	require.NoError(t, json.Unmarshal([]byte(storedDependency), &dependencyIDs))
	require.Equal(t, []string{body.Data.TaskIDsByReference["first"]}, dependencyIDs)

	require.NoError(t, db.Exec(`CREATE FUNCTION reject_hex_workflow_task() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.tool = 'dig' THEN
				RAISE EXCEPTION 'fixture task rejected';
			END IF;
			RETURN NEW;
		END
		$$`).Error)
	require.NoError(t, db.Exec(`CREATE TRIGGER reject_hex_workflow_task BEFORE INSERT ON hex_workspace_workflow_tasks
		FOR EACH ROW EXECUTE FUNCTION reject_hex_workflow_task()`).Error)
	rollbackRequest := `{"tasks":[{"ref":"safe","action":"whoami","target":"localhost"},{"ref":"rejected","action":"dig","target":"localhost","depends_on":["safe"]}]}`
	rollbackContext, rollbackRecorder := newHexWorkspaceDeleteContext(http.MethodPost, "run-1", 1, nil)
	rollbackContext.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(rollbackRequest))
	rollbackContext.Request.Header.Set("Content-Type", "application/json")
	svc.CreateWorkflow(rollbackContext)
	require.NotEqual(t, http.StatusAccepted, rollbackRecorder.Code)
	var taskCount int
	require.NoError(t, db.Raw("SELECT COUNT(*) FROM hex_workspace_workflow_tasks").Row().Scan(&taskCount))
	require.Equal(t, 2, taskCount)
}

func TestHexWorkspaceService_PersistWorkflowEvidencePostgres_RollsBackPartialEvidence(t *testing.T) {
	db := openHexWorkflowPostgres(t)
	require.NoError(t, db.Exec(`CREATE FUNCTION reject_hex_evidence() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.data->>'reject' = 'true' THEN
				RAISE EXCEPTION 'evidence rejected';
			END IF;
			RETURN NEW;
		END
		$$`).Error)
	require.NoError(t, db.Exec(`CREATE TRIGGER reject_hex_evidence BEFORE INSERT ON hex_workspace_workflow_evidence
		FOR EACH ROW EXECUTE FUNCTION reject_hex_evidence()`).Error)

	svc := NewHexWorkspaceService(db, "tenant-a")
	err := svc.persistWorkflowEvidence("task-1", "run-1", "httpx", "127.0.0.1",
		"{\"url\":\"https://127.0.0.1/\"}\n{\"reject\":true}")
	require.ErrorContains(t, err, "persist httpx evidence")

	var count int
	require.NoError(t, db.Raw("SELECT COUNT(*) FROM hex_workspace_workflow_evidence").Row().Scan(&count))
	require.Zero(t, count)
}

func TestHexWorkspaceService_RunWorkflowTaskPostgres_ClaimsOnceAcrossWorkers(t *testing.T) {
	db := openHexWorkflowPostgres(t)
	require.NoError(t, db.Exec(`INSERT INTO hex_workspace_runs (id, tenant_id, allowed_assets, excluded_assets)
		VALUES ('run-1', 'tenant-a', '["example.test"]', '[]')`).Error)
	seedWorkflowTask(t, db, "task-once", "dig", "", "queued", false)

	started := make(chan struct{}, 2)
	release := make(chan struct{})
	var calls atomic.Int32
	svc := NewHexWorkspaceService(db, "tenant-a")
	svc.workflowExecutor = func(context.Context, []string) tools.AssessmentExecutionResult {
		calls.Add(1)
		started <- struct{}{}
		<-release
		return tools.AssessmentExecutionResult{ExitCode: 0}
	}
	done := make(chan struct{})
	go func() {
		svc.runWorkflowTask("task-once")
		close(done)
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first execution did not start")
	}
	secondDone := make(chan struct{})
	go func() {
		svc.runWorkflowTask("task-once")
		close(secondDone)
	}()
	time.Sleep(50 * time.Millisecond)
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("claimed task did not finish")
	}
	select {
	case <-secondDone:
	case <-time.After(5 * time.Second):
		t.Fatal("second worker did not exit")
	}
	require.EqualValues(t, 1, calls.Load())
	var status string
	require.NoError(t, db.Raw("SELECT status FROM hex_workspace_workflow_tasks WHERE id = 'task-once'").
		Row().Scan(&status))
	require.Equal(t, "complete", status)
}

func TestHexWorkspaceService_RunWorkflowTaskPostgres_RetriesInDependencyOrder(t *testing.T) {
	db := openHexWorkflowPostgres(t)
	require.NoError(t, db.Exec(`INSERT INTO hex_workspace_runs (id, tenant_id, allowed_assets, excluded_assets)
		VALUES ('run-1', 'tenant-a', '["example.test"]', '[]')`).Error)
	seedWorkflowTask(t, db, "task-first-pg", "dig", "", "queued", false)
	seedWorkflowTask(t, db, "task-second-pg", "nslookup", "task-first-pg", "queued", false)

	var digCalls atomic.Int32
	executed := make(chan string, 3)
	svc := NewHexWorkspaceService(db, "tenant-a")
	svc.workflowExecutor = func(_ context.Context, command []string) tools.AssessmentExecutionResult {
		executed <- command[0]
		if command[0] == "dig" && digCalls.Add(1) == 1 {
			return tools.AssessmentExecutionResult{ExitCode: 2, Stderr: "temporary fixture failure"}
		}
		return tools.AssessmentExecutionResult{ExitCode: 0}
	}
	secondDone := make(chan struct{})
	go func() {
		svc.runWorkflowTask("task-second-pg")
		close(secondDone)
	}()
	select {
	case command := <-executed:
		t.Fatalf("dependent PostgreSQL task executed before prerequisite: %s", command)
	case <-time.After(150 * time.Millisecond):
	}
	svc.runWorkflowTask("task-first-pg")
	for _, want := range []string{"dig", "dig", "nslookup"} {
		select {
		case command := <-executed:
			require.Equal(t, want, command)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %s execution", want)
		}
	}
	select {
	case <-secondDone:
	case <-time.After(5 * time.Second):
		t.Fatal("dependent task did not finish")
	}
	var status string
	var attempts int
	require.NoError(t, db.Raw("SELECT status, attempts FROM hex_workspace_workflow_tasks WHERE id='task-first-pg'").
		Row().Scan(&status, &attempts))
	require.Equal(t, "complete", status)
	require.Equal(t, 2, attempts)
	require.NoError(t, db.Raw("SELECT status FROM hex_workspace_workflow_tasks WHERE id='task-second-pg'").
		Row().Scan(&status))
	require.Equal(t, "complete", status)
}

func TestHexWorkspaceService_RunWorkflowTaskPostgres_CancellationPreventsExecution(t *testing.T) {
	db := openHexWorkflowPostgres(t)
	require.NoError(t, db.Exec(`INSERT INTO hex_workspace_runs (id, tenant_id, allowed_assets, excluded_assets)
		VALUES ('run-1', 'tenant-a', '["example.test"]', '[]')`).Error)
	seedWorkflowTask(t, db, "task-cancel-pg", "dig", "", "queued", true)

	var calls atomic.Int32
	svc := NewHexWorkspaceService(db, "tenant-a")
	svc.workflowExecutor = func(context.Context, []string) tools.AssessmentExecutionResult {
		calls.Add(1)
		return tools.AssessmentExecutionResult{ExitCode: 0}
	}
	svc.runWorkflowTask("task-cancel-pg")

	var status, taskError string
	require.NoError(t, db.Raw("SELECT status, error FROM hex_workspace_workflow_tasks WHERE id='task-cancel-pg'").
		Row().Scan(&status, &taskError))
	require.Equal(t, "cancelled", status)
	require.Equal(t, "cancellation requested", taskError)
	require.Zero(t, calls.Load())
}

func TestHexWorkspaceService_RecoverWorkflowTasksPostgres_ResumesWithinRetryLimit(t *testing.T) {
	db := openHexWorkflowPostgres(t)
	require.NoError(t, db.Exec(`INSERT INTO hex_workspace_runs (id, tenant_id, allowed_assets, excluded_assets)
		VALUES ('run-1', 'tenant-a', '["example.test"]', '[]')`).Error)
	seedWorkflowTask(t, db, "task-recover", "dig", "", "running", false)
	require.NoError(t, db.Exec(`UPDATE hex_workspace_workflow_tasks
		SET attempts = 1, started_at = NOW() - INTERVAL '4 minutes' WHERE id = 'task-recover'`).Error)

	var calls atomic.Int32
	svc := NewHexWorkspaceService(db, "tenant-a")
	svc.workflowExecutor = func(context.Context, []string) tools.AssessmentExecutionResult {
		calls.Add(1)
		return tools.AssessmentExecutionResult{ExitCode: 0}
	}
	svc.recoverWorkflowTasks()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var status string
		require.NoError(t, db.Raw("SELECT status FROM hex_workspace_workflow_tasks WHERE id = 'task-recover'").
			Row().Scan(&status))
		if status == "complete" || status == "failed" {
			require.Equal(t, "complete", status)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	var status string
	var attempts int
	require.NoError(t, db.Raw("SELECT status, attempts FROM hex_workspace_workflow_tasks WHERE id = 'task-recover'").
		Row().Scan(&status, &attempts))
	require.Equal(t, "complete", status)
	require.Equal(t, 2, attempts)
	require.EqualValues(t, 1, calls.Load())
}

func TestHexWorkspaceService_RecoverAssessmentJobsPostgres_PersistsReportOnce(t *testing.T) {
	db := openHexWorkflowPostgres(t)
	require.NoError(t, db.Exec(`CREATE TABLE hex_workspace_assessment_jobs (
		id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, run_id TEXT NOT NULL, owner_user_id BIGINT NOT NULL,
		status TEXT NOT NULL DEFAULT 'queued', report_id TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '',
		task_ids JSONB NOT NULL DEFAULT '[]'::jsonb, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	)`).Error)
	require.NoError(t, db.Exec(`CREATE TABLE hex_workspace_findings (
		id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, workspace_id TEXT NOT NULL, run_id TEXT NOT NULL,
		target TEXT NOT NULL, tool TEXT NOT NULL, detection_type TEXT NOT NULL, severity TEXT NOT NULL,
		evidence_id BIGINT NOT NULL, reproduction_notes TEXT NOT NULL, verification_status TEXT NOT NULL,
		remediation TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	)`).Error)
	require.NoError(t, db.Exec(`CREATE TABLE hex_workspace_reports (
		id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, owner_user_id BIGINT NOT NULL, created_by_user_id BIGINT NOT NULL,
		run_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL, asset TEXT NOT NULL, impact TEXT NOT NULL,
		reproduction_summary TEXT NOT NULL, evidence JSONB NOT NULL, remediation TEXT NOT NULL,
		reference_urls JSONB NOT NULL, status TEXT NOT NULL, revision INTEGER NOT NULL,
		created_at TIMESTAMPTZ NOT NULL, updated_at TIMESTAMPTZ NOT NULL
	)`).Error)
	require.NoError(t, db.Exec(`INSERT INTO hex_workspace_runs (id, tenant_id, allowed_assets, excluded_assets)
		VALUES ('run-1', 'tenant-a', '["example.test"]', '[]')`).Error)
	seedWorkflowTask(t, db, "task-report", "httpx", "", "complete", false)
	require.NoError(t, db.Exec(`INSERT INTO hex_workspace_workflow_evidence
		(tenant_id, run_id, task_id, tool, target, data)
		VALUES ('tenant-a', 'run-1', 'task-report', 'httpx', 'example.test', '{"url":"https://example.test/"}')`).Error)
	require.NoError(t, db.Exec(`INSERT INTO hex_workspace_assessment_jobs
		(id, tenant_id, run_id, owner_user_id, status, task_ids, updated_at)
		VALUES ('job-1', 'tenant-a', 'run-1', 1, 'running', '["task-report"]', NOW() - INTERVAL '11 minutes')`).Error)

	svc := NewHexWorkspaceService(db, "tenant-a")
	svc.recoverAssessmentJobs()
	require.Eventually(t, func() bool {
		var status string
		if err := db.Raw("SELECT status FROM hex_workspace_assessment_jobs WHERE id='job-1'").
			Row().Scan(&status); err != nil {
			return false
		}
		return status == "complete"
	}, 5*time.Second, 20*time.Millisecond)
	svc.recoverAssessmentJobs()

	var reports, findings int
	require.NoError(t, db.Raw("SELECT COUNT(*) FROM hex_workspace_reports").Row().Scan(&reports))
	require.NoError(t, db.Raw("SELECT COUNT(*) FROM hex_workspace_findings").Row().Scan(&findings))
	require.Equal(t, 1, reports)
	require.Equal(t, 1, findings)
}

func openHexWorkflowPostgres(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := os.Getenv("HEXBOUNTY_TEST_DSN")
	if dsn == "" {
		t.Fatal("HEXBOUNTY_TEST_DSN is unset; HexBounty PostgreSQL tests require a PostgreSQL server")
	}
	admin, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	schema := fmt.Sprintf("hex_workflow_%d", time.Now().UnixNano())
	_, err = admin.Exec("CREATE SCHEMA " + schema)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, dropErr := admin.Exec("DROP SCHEMA " + schema + " CASCADE")
		require.NoError(t, dropErr)
		require.NoError(t, admin.Close())
	})

	tenantURL, err := url.Parse(dsn)
	require.NoError(t, err)
	query := tenantURL.Query()
	query.Set("options", "-c search_path="+schema+",public")
	tenantURL.RawQuery = query.Encode()
	db, err := gorm.Open("postgres", tenantURL.String())
	require.NoError(t, err)
	sqlDB := db.DB()
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { require.NoError(t, db.Close()) })

	for _, statement := range []string{
		`CREATE TABLE hex_workspace_runs (
			id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, allowed_assets JSONB NOT NULL, excluded_assets JSONB NOT NULL
		)`,
		`CREATE TABLE hex_workspace_workflow_tasks (
			id TEXT PRIMARY KEY, execution_id TEXT NOT NULL DEFAULT '', idempotency_key TEXT NOT NULL DEFAULT '',
			tenant_id TEXT NOT NULL, run_id TEXT NOT NULL, user_id BIGINT NOT NULL,
			tool TEXT NOT NULL, target TEXT NOT NULL, ports JSONB NOT NULL, path TEXT NOT NULL, scheme TEXT NOT NULL,
			depends_on TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued', attempts INTEGER NOT NULL DEFAULT 0,
			max_attempts INTEGER NOT NULL DEFAULT 2, cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
			stdout TEXT NOT NULL DEFAULT '', stderr TEXT NOT NULL DEFAULT '', exit_code INTEGER NOT NULL DEFAULT -1,
			duration_ms BIGINT NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			started_at TIMESTAMPTZ, completed_at TIMESTAMPTZ
		)`,
		`CREATE TABLE hex_workspace_workflow_evidence (
			id BIGSERIAL PRIMARY KEY, tenant_id TEXT NOT NULL, run_id TEXT NOT NULL,
			task_id TEXT NOT NULL, tool TEXT NOT NULL, target TEXT NOT NULL, data JSONB NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,
	} {
		require.NoError(t, db.Exec(statement).Error)
	}
	return db
}
