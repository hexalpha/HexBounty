package services

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"hexbounty/pkg/tools"

	"github.com/jinzhu/gorm"
	"github.com/stretchr/testify/require"
)

func TestValidateWorkflowDependencyGraph_RejectsCycles(t *testing.T) {
	require.NoError(t, validateWorkflowDependencyGraph([][]int{{}, {0}, {0, 1}}))
	require.ErrorContains(t, validateWorkflowDependencyGraph([][]int{{1}, {0}}), "cycle")
	require.ErrorContains(t, validateWorkflowDependencyGraph([][]int{{2}}), "index")
	require.Equal(t, []string{"persisted-task-id"}, workflowDependencyIDs("persisted-task-id"))
	require.Equal(t, []string{"first-id", "second-id"}, workflowDependencyIDs(`["first-id","second-id"]`))
}

func TestRecoverWorkflowTasksMarksInterruptedExecutionNeedsReviewWithoutRedispatch(t *testing.T) {
	db := setupWorkflowCreateDB(t)
	defer db.Close()
	svc := NewHexWorkspaceService(db, "tenant-a")
	var executions atomic.Int32
	svc.workflowExecutor = func(context.Context, []string) tools.AssessmentExecutionResult {
		executions.Add(1)
		return tools.AssessmentExecutionResult{ExitCode: 0, Stdout: "must not run again"}
	}
	const taskID = "execution-identity-1"
	require.NoError(t, db.Exec(`INSERT INTO hex_workspace_workflow_tasks
		(id, execution_id, idempotency_key, tenant_id, run_id, user_id, tool, target, ports, path, scheme, depends_on,
		 status, attempts, max_attempts, stdout, stderr, exit_code, duration_ms)
		VALUES (?, ?, ?, 'tenant-a', 'run-1', 1, 'whoami', 'localhost', '[]', '', 'https', '',
		 'running', 1, 2, 'partial output before restart', 'partial stderr', -1, 25)`,
		taskID, taskID, "workflow:"+taskID).Error)

	svc.recoverWorkflowTasks()

	var row struct {
		Status         string `gorm:"column:status"`
		ExecutionID    string `gorm:"column:execution_id"`
		IdempotencyKey string `gorm:"column:idempotency_key"`
		Stdout         string `gorm:"column:stdout"`
		Stderr         string `gorm:"column:stderr"`
		ExitCode       int    `gorm:"column:exit_code"`
		Error          string `gorm:"column:error"`
	}
	require.NoError(t, db.Raw(`SELECT status, execution_id, idempotency_key, stdout, stderr, exit_code, error
		FROM hex_workspace_workflow_tasks WHERE id = ?`, taskID).Scan(&row).Error)
	require.Equal(t, "needs_review", row.Status)
	require.Equal(t, taskID, row.ExecutionID)
	require.Equal(t, "workflow:"+taskID, row.IdempotencyKey)
	require.Equal(t, "partial output before restart", row.Stdout)
	require.Equal(t, "partial stderr", row.Stderr)
	require.Equal(t, -1, row.ExitCode)
	require.Contains(t, row.Error, "uncertain")
	require.Zero(t, executions.Load(), "uncertain execution must never be redispatched")
	events := svc.eventsAfter("run-1", 0)
	require.Len(t, events, 1)
	require.Equal(t, "recovery", events[0].Phase)
	require.Contains(t, string(events[0].Payload), `"executionId":"execution-identity-1"`)
}

func setupWorkflowCreateDB(t *testing.T) *gorm.DB {
	t.Helper()
	db := setupHexWorkspaceDeleteDB(t)
	db.DB().SetMaxOpenConns(1)
	for _, statement := range []string{
		`ALTER TABLE hex_workspace_runs ADD COLUMN authorization_confirmed BOOLEAN NOT NULL DEFAULT FALSE`,
		`CREATE TABLE hex_workspace_workflow_tasks (
			id TEXT PRIMARY KEY, execution_id TEXT NOT NULL DEFAULT '', idempotency_key TEXT NOT NULL DEFAULT '',
			tenant_id TEXT NOT NULL, run_id TEXT NOT NULL, user_id INTEGER NOT NULL,
			tool TEXT NOT NULL, target TEXT NOT NULL, ports TEXT NOT NULL, path TEXT NOT NULL,
			scheme TEXT NOT NULL CHECK (scheme IN ('http', 'https')),
			depends_on TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued', attempts INTEGER NOT NULL DEFAULT 0,
			max_attempts INTEGER NOT NULL DEFAULT 2, cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
			stdout TEXT NOT NULL DEFAULT '', stderr TEXT NOT NULL DEFAULT '', exit_code INTEGER NOT NULL DEFAULT -1,
			duration_ms INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '', created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			started_at DATETIME, completed_at DATETIME
		)`,
		`CREATE TABLE hex_workspace_workflow_evidence (
			id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, run_id TEXT NOT NULL,
			task_id TEXT NOT NULL, tool TEXT NOT NULL, target TEXT NOT NULL, data TEXT NOT NULL
		)`,
		`CREATE TABLE hex_workspace_events (
			sequence INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, run_id TEXT NOT NULL,
			user_id INTEGER NOT NULL, event_type TEXT NOT NULL, phase TEXT NOT NULL, severity TEXT NOT NULL,
			message TEXT NOT NULL, stdout TEXT NOT NULL, stderr TEXT NOT NULL, payload TEXT NOT NULL,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE hex_workspace_approvals (
			id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT, run_id TEXT, user_id INTEGER,
			action TEXT, command_preview TEXT, command_fingerprint TEXT, status TEXT, agent_decision_id TEXT,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
	} {
		require.NoError(t, db.Exec(statement).Error)
	}
	seedHexWorkspaceDeleteRun(t, db, "tenant-a", "run-1", 1)
	require.NoError(t, db.Exec(`UPDATE hex_workspace_runs SET target='localhost',
		allowed_assets='["localhost"]', authorization_confirmed=TRUE WHERE id='run-1'`).Error)
	return db
}

func TestHexWorkspaceService_CreateWorkflowResolvesReferencesAndRunsInDependencyOrder(t *testing.T) {
	db := setupWorkflowCreateDB(t)
	defer db.Close()
	svc := NewHexWorkspaceService(db, "tenant-a")
	executed := make(chan string, 2)
	svc.workflowExecutor = func(_ context.Context, command []string) tools.AssessmentExecutionResult {
		executed <- command[0]
		return tools.AssessmentExecutionResult{ExitCode: 0}
	}
	request := `{"tasks":[{"ref":"step-a","action":"whoami","target":"localhost"},{"ref":"step-b","action":"uname","target":"localhost","depends_on":["step-a"]}]}`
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
	require.NotEqual(t, body.Data.TaskIDsByReference["step-a"], body.Data.TaskIDsByReference["step-b"])

	for _, want := range []string{"whoami", "uname"} {
		select {
		case got := <-executed:
			require.Equal(t, want, got)
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for fixture action %q", want)
		}
	}
	var dependency string
	require.NoError(t, db.Raw("SELECT depends_on FROM hex_workspace_workflow_tasks WHERE id = ?",
		body.Data.TaskIDsByReference["step-b"]).Row().Scan(&dependency))
	require.JSONEq(t, `["`+body.Data.TaskIDsByReference["step-a"]+`"]`, dependency)
}

func TestHexWorkspaceService_CreateWorkflowNormalizesNonWebSchemes(t *testing.T) {
	db := setupWorkflowCreateDB(t)
	defer db.Close()
	svc := NewHexWorkspaceService(db, "tenant-a")
	svc.workflowExecutor = func(_ context.Context, command []string) tools.AssessmentExecutionResult {
		return tools.AssessmentExecutionResult{ExitCode: 0, Stdout: "OK"}
	}
	request := `{"tasks":[{"ref":"dns-check","action":"dig","target":"localhost"}]}`
	c, w := newHexWorkspaceDeleteContext(http.MethodPost, "run-1", 1, nil)
	c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(request))
	c.Request.Header.Set("Content-Type", "application/json")
	svc.CreateWorkflow(c)
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())

	var taskID string
	require.NoError(t, db.Raw("SELECT id FROM hex_workspace_workflow_tasks WHERE run_id = ? AND tool = ?", "run-1", "dig").Row().Scan(&taskID))
	var scheme string
	require.NoError(t, db.Raw("SELECT scheme FROM hex_workspace_workflow_tasks WHERE id = ?", taskID).Row().Scan(&scheme))
	require.Equal(t, "https", scheme)
}

func TestHexWorkspaceService_CreateWorkflowRejectsInvalidReferencesWithoutInserts(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "duplicate references", body: `{"tasks":[{"ref":"same","action":"whoami","target":"localhost"},{"ref":"same","action":"uname","target":"localhost"}]}`},
		{name: "unknown dependency", body: `{"tasks":[{"ref":"step-a","action":"whoami","target":"localhost","depends_on":["missing"]}]}`},
		{name: "cycle", body: `{"tasks":[{"ref":"step-a","action":"whoami","target":"localhost","depends_on":["step-b"]},{"ref":"step-b","action":"uname","target":"localhost","depends_on":["step-a"]}]}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			db := setupWorkflowCreateDB(t)
			defer db.Close()
			svc := NewHexWorkspaceService(db, "tenant-a")
			c, w := newHexWorkspaceDeleteContext(http.MethodPost, "run-1", 1, nil)
			c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(test.body))
			c.Request.Header.Set("Content-Type", "application/json")
			svc.CreateWorkflow(c)
			require.NotEqual(t, http.StatusAccepted, w.Code)
			var count int
			require.NoError(t, db.Raw("SELECT COUNT(*) FROM hex_workspace_workflow_tasks").Row().Scan(&count))
			require.Zero(t, count)
		})
	}
}

func TestHexWorkspaceService_CreateWorkflowRollsBackPartialGraph(t *testing.T) {
	db := setupWorkflowCreateDB(t)
	defer db.Close()
	require.NoError(t, db.Exec(`CREATE TRIGGER reject_second_workflow_task
		BEFORE INSERT ON hex_workspace_workflow_tasks
		WHEN NEW.tool = 'uname'
		BEGIN SELECT RAISE(ABORT, 'fixture insert rejected'); END`).Error)
	svc := NewHexWorkspaceService(db, "tenant-a")
	request := `{"tasks":[{"ref":"step-a","action":"whoami","target":"localhost"},{"ref":"step-b","action":"uname","target":"localhost","depends_on":["step-a"]}]}`
	c, w := newHexWorkspaceDeleteContext(http.MethodPost, "run-1", 1, nil)
	c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(request))
	c.Request.Header.Set("Content-Type", "application/json")
	svc.CreateWorkflow(c)
	require.NotEqual(t, http.StatusAccepted, w.Code)
	var count int
	require.NoError(t, db.Raw("SELECT COUNT(*) FROM hex_workspace_workflow_tasks").Row().Scan(&count))
	require.Zero(t, count)
}

func TestHexWorkspaceService_PersistWorkflowEvidenceIsAtomic(t *testing.T) {
	db := setupTestDB(t)
	require.NoError(t, db.Exec(`CREATE TABLE hex_workspace_workflow_evidence (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		tenant_id TEXT NOT NULL,
		run_id TEXT NOT NULL,
		task_id TEXT NOT NULL,
		tool TEXT NOT NULL,
		target TEXT NOT NULL,
		data TEXT NOT NULL
	)`).Error)
	require.NoError(t, db.Exec(`CREATE TRIGGER reject_second_evidence BEFORE INSERT ON hex_workspace_workflow_evidence
		WHEN NEW.data = '{"reject":true}' BEGIN SELECT RAISE(ABORT, 'evidence rejected'); END`).Error)
	t.Cleanup(func() { require.NoError(t, db.Close()) })

	svc := NewHexWorkspaceService(db, "tenant-a")
	err := svc.persistWorkflowEvidence("task-1", "run-1", "httpx", "127.0.0.1",
		"{\"url\":\"https://127.0.0.1:8543/\"}\n{\"reject\":true}")
	require.ErrorContains(t, err, "persist httpx evidence")

	var count int
	require.NoError(t, db.Raw("SELECT COUNT(*) FROM hex_workspace_workflow_evidence").Row().Scan(&count))
	require.Zero(t, count)
}

func TestHexWorkspaceService_RunWorkflowTaskRetriesFailedExecution(t *testing.T) {
	db := setupWorkflowDB(t)
	defer db.Close()
	seedWorkflowTask(t, db, "task-retry", "dig", "", "queued", false)

	var calls atomic.Int32
	svc := NewHexWorkspaceService(db, "tenant-a")
	svc.workflowExecutor = func(context.Context, []string) tools.AssessmentExecutionResult {
		if calls.Add(1) == 1 {
			return tools.AssessmentExecutionResult{ExitCode: 2, Stderr: "temporary failure"}
		}
		return tools.AssessmentExecutionResult{ExitCode: 0, Stdout: "answer"}
	}

	svc.runWorkflowTask("task-retry")

	var status, stdout, taskError string
	var attempts int
	require.NoError(t, db.Raw(`SELECT status, attempts, stdout, error FROM hex_workspace_workflow_tasks WHERE id = ?`,
		"task-retry").Row().Scan(&status, &attempts, &stdout, &taskError))
	require.Equal(t, "complete", status)
	require.Equal(t, 2, attempts)
	require.Equal(t, "answer", stdout)
	require.Empty(t, taskError)
	require.EqualValues(t, 2, calls.Load())
}

func TestHexWorkspaceService_RunWorkflowTaskPreventsConcurrentDuplicateExecution(t *testing.T) {
	db := setupWorkflowDB(t)
	defer db.Close()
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
	done := make(chan struct{}, 2)
	go func() { svc.runWorkflowTask("task-once"); done <- struct{}{} }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first execution did not start")
	}
	go func() { svc.runWorkflowTask("task-once"); done <- struct{}{} }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("duplicate worker did not leave the task claim")
	}
	close(release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("claimed task did not finish")
	}

	require.EqualValues(t, 1, calls.Load())
	var status string
	require.NoError(t, db.Raw("SELECT status FROM hex_workspace_workflow_tasks WHERE id = ?", "task-once").
		Row().Scan(&status))
	require.Equal(t, "complete", status)
}

func TestHexWorkspaceService_RunWorkflowTaskWaitsForDependency(t *testing.T) {
	db := setupWorkflowDB(t)
	defer db.Close()
	seedWorkflowTask(t, db, "task-first", "dig", "", "queued", false)
	seedWorkflowTask(t, db, "task-second", "nslookup", "task-first", "queued", false)

	executed := make(chan string, 2)
	svc := NewHexWorkspaceService(db, "tenant-a")
	svc.workflowExecutor = func(_ context.Context, command []string) tools.AssessmentExecutionResult {
		executed <- command[0]
		return tools.AssessmentExecutionResult{ExitCode: 0}
	}
	secondDone := make(chan struct{})
	go func() { svc.runWorkflowTask("task-second"); close(secondDone) }()
	select {
	case early := <-executed:
		t.Fatalf("dependent task executed before its prerequisite: %s", early)
	case <-time.After(200 * time.Millisecond):
	}
	svc.runWorkflowTask("task-first")
	select {
	case first := <-executed:
		require.Equal(t, "dig", first)
	case <-time.After(2 * time.Second):
		t.Fatal("first task did not execute")
	}
	select {
	case second := <-executed:
		require.Equal(t, "nslookup", second)
	case <-time.After(2 * time.Second):
		t.Fatal("dependent task did not execute")
	}
	select {
	case <-secondDone:
	case <-time.After(2 * time.Second):
		t.Fatal("dependent task did not finish")
	}
}

func TestHexWorkspaceService_RunWorkflowTaskCancelsBeforeExecution(t *testing.T) {
	db := setupWorkflowDB(t)
	defer db.Close()
	seedWorkflowTask(t, db, "task-cancel", "dig", "", "queued", true)

	var calls atomic.Int32
	svc := NewHexWorkspaceService(db, "tenant-a")
	svc.workflowExecutor = func(context.Context, []string) tools.AssessmentExecutionResult {
		calls.Add(1)
		return tools.AssessmentExecutionResult{ExitCode: 0}
	}
	svc.runWorkflowTask("task-cancel")

	var status string
	require.NoError(t, db.Raw("SELECT status FROM hex_workspace_workflow_tasks WHERE id = ?", "task-cancel").
		Row().Scan(&status))
	require.Equal(t, "cancelled", status)
	require.Zero(t, calls.Load())
}

func TestHexWorkspaceService_RunWorkflowTaskCancelsActiveExecution(t *testing.T) {
	db := setupWorkflowDB(t)
	defer db.Close()
	seedWorkflowTask(t, db, "task-active-cancel", "dig", "", "queued", false)

	started := make(chan struct{})
	svc := NewHexWorkspaceService(db, "tenant-a")
	svc.workflowExecutor = func(ctx context.Context, _ []string) tools.AssessmentExecutionResult {
		close(started)
		<-ctx.Done()
		return tools.AssessmentExecutionResult{ExitCode: -1, Stderr: ctx.Err().Error()}
	}
	done := make(chan struct{})
	go func() {
		svc.runWorkflowTask("task-active-cancel")
		close(done)
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("workflow command did not start")
	}
	require.NoError(t, db.Exec(`UPDATE hex_workspace_workflow_tasks SET cancel_requested = TRUE WHERE id = ?`,
		"task-active-cancel").Error)
	svc.workflowMu.Lock()
	cancel := svc.workflowCancels["task-active-cancel"]
	svc.workflowMu.Unlock()
	require.NotNil(t, cancel)
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled workflow command did not exit")
	}
	var status, taskError string
	require.NoError(t, db.Raw(`SELECT status, error FROM hex_workspace_workflow_tasks WHERE id = ?`,
		"task-active-cancel").Row().Scan(&status, &taskError))
	require.Equal(t, "cancelled", status)
	require.Equal(t, "cancellation requested", taskError)
}

func setupWorkflowDB(t *testing.T) *gorm.DB {
	t.Helper()
	db := setupTestDB(t)
	db.DB().SetMaxOpenConns(1)
	for _, statement := range []string{
		`CREATE TABLE hex_workspace_runs (
			id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, allowed_assets TEXT NOT NULL, excluded_assets TEXT NOT NULL, authorization_confirmed BOOLEAN NOT NULL DEFAULT TRUE
		)`,
		`CREATE TABLE hex_workspace_workflow_tasks (
			id TEXT PRIMARY KEY, execution_id TEXT NOT NULL DEFAULT '', idempotency_key TEXT NOT NULL DEFAULT '',
			tenant_id TEXT NOT NULL, run_id TEXT NOT NULL, user_id INTEGER NOT NULL,
			tool TEXT NOT NULL, target TEXT NOT NULL, ports TEXT NOT NULL, path TEXT NOT NULL, scheme TEXT NOT NULL,
			depends_on TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued', attempts INTEGER NOT NULL DEFAULT 0,
			max_attempts INTEGER NOT NULL DEFAULT 2, cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
			stdout TEXT NOT NULL DEFAULT '', stderr TEXT NOT NULL DEFAULT '', exit_code INTEGER NOT NULL DEFAULT -1,
			duration_ms INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '', created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			started_at DATETIME, completed_at DATETIME
		)`,
		`CREATE TABLE hex_workspace_workflow_evidence (
			id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, run_id TEXT NOT NULL,
			task_id TEXT NOT NULL, tool TEXT NOT NULL, target TEXT NOT NULL, data TEXT NOT NULL
		)`,
	} {
		require.NoError(t, db.Exec(statement).Error)
	}
	assets, err := json.Marshal([]string{"example.test"})
	require.NoError(t, err)
	require.NoError(t, db.Exec(`INSERT INTO hex_workspace_runs (id, tenant_id, allowed_assets, excluded_assets)
		VALUES ('run-1', 'tenant-a', ?, '[]')`, string(assets)).Error)
	return db
}

func seedWorkflowTask(t *testing.T, db *gorm.DB, id, tool, dependsOn, status string, cancelRequested bool) {
	t.Helper()
	require.NoError(t, db.Exec(`INSERT INTO hex_workspace_workflow_tasks
		(id, tenant_id, run_id, user_id, tool, target, ports, path, scheme, depends_on, status, max_attempts, cancel_requested)
		VALUES (?, 'tenant-a', 'run-1', 1, ?, 'example.test', '[]', '', 'https', ?, ?, 2, ?)`,
		id, tool, dependsOn, status, cancelRequested).Error)
}

func TestWorkflowRejectsUnconfirmedAuthorization(t *testing.T) {
	db := setupWorkflowCreateDB(t)
	defer db.Close()
	require.NoError(t, db.Exec(`UPDATE hex_workspace_runs SET authorization_confirmed=FALSE`).Error)
	svc := NewHexWorkspaceService(db, "tenant-a")
	c, w := newHexWorkspaceDeleteContext("POST", "run-1", 1, nil)
	c.Request = httptest.NewRequest("POST", "/", strings.NewReader(`{"tasks":[{"tool":"kali_id","target":"localhost"}]}`))
	c.Request.Header.Set("Content-Type", "application/json")
	svc.CreateWorkflow(c)
	require.NotEqual(t, 202, w.Code)
	var count int
	require.NoError(t, db.Raw(`SELECT COUNT(*) FROM hex_workspace_workflow_tasks`).Row().Scan(&count))
	require.Zero(t, count)
}

func TestWorkflowRechecksAuthorizationBeforeDispatch(t *testing.T) {
	db := setupWorkflowDB(t)
	defer db.Close()
	seedWorkflowTask(t, db, "revoked", "whoami", "", "queued", false)
	require.NoError(t, db.Exec(`UPDATE hex_workspace_runs SET authorization_confirmed=FALSE`).Error)
	svc := NewHexWorkspaceService(db, "tenant-a")
	called := false
	svc.workflowExecutor = func(context.Context, []string) tools.AssessmentExecutionResult {
		called = true
		return tools.AssessmentExecutionResult{ExitCode: 0}
	}
	svc.runWorkflowTask("revoked")
	require.False(t, called)
	var status string
	require.NoError(t, db.Raw(`SELECT status FROM hex_workspace_workflow_tasks WHERE id='revoked'`).Row().Scan(&status))
	require.Equal(t, "failed", status)
}
