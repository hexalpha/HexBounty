package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/stretchr/testify/require"
	"github.com/vxcontrol/langchaingo/llms"
	"hexbounty/pkg/config"
	"hexbounty/pkg/database"
	"hexbounty/pkg/providers/provider"
	"hexbounty/pkg/providers/tester/mock"
	"hexbounty/pkg/tools"
	"strings"
	"testing"
	"time"
)

type constrainedOwnerDB struct {
	database.Querier
	task database.Task
	err  error
}

type diagnosticChainDB struct {
	constrainedOwnerDB
	contextParam database.UpdateSubtaskContextParams
	chainParam   database.CreateMsgChainParams
}

func (db *diagnosticChainDB) UpdateSubtaskContext(
	_ context.Context,
	arg database.UpdateSubtaskContextParams,
) (database.Subtask, error) {
	db.contextParam = arg
	return database.Subtask{ID: arg.ID, Context: arg.Context}, nil
}

func (db *diagnosticChainDB) CreateMsgChain(
	_ context.Context,
	arg database.CreateMsgChainParams,
) (database.Msgchain, error) {
	db.chainParam = arg
	return database.Msgchain{ID: 77}, nil
}

func (constrainedOwnerDB) GetFlow(_ context.Context, id int64) (database.Flow, error) {
	return database.Flow{ID: id, UserID: 1}, nil
}

func (db constrainedOwnerDB) GetTask(_ context.Context, _ int64) (database.Task, error) {
	return db.task, db.err
}

func TestConstrainedUnrestrictedFlowHasNoExactCommandPrompt(t *testing.T) {
	cfg := &config.Config{TerminalBackend: "host-ssh", HostTerminalCommandPolicy: "unrestricted", HostSSHStartDir: "/home/assessment-user"}
	input := "Use only the original Kali host terminal to check the requested local service. No external search."
	executor, err := tools.NewFlowToolsExecutor(constrainedOwnerDB{}, cfg, nil, tools.InputToolPolicy(input, nil), 1, 21)
	require.NoError(t, err)
	require.Empty(t, tools.ExecutorPolicy(executor).AllowedCommands)
	fp := newFlowProvider()
	fp.cfg, fp.executor = cfg, executor
	fp.flowID = 21
	fp.db = constrainedOwnerDB{task: database.Task{ID: 1, FlowID: 21, Input: input}}
	chain := fp.constrainTerminalChain([]llms.MessageContent{llms.TextParts(llms.ChatMessageTypeSystem, "old instructions"), llms.TextParts(llms.ChatMessageTypeHuman, input)})
	prompt := chain[0].Parts[0].(llms.TextContent).Text
	require.Contains(t, prompt, "no exact-command allowlist")
	require.Contains(t, prompt, "Search, browser, web research and delegated agents are disabled")
	require.Equal(t, input, chain[1].Parts[0].(llms.TextContent).Text)
	subtasks, err := fp.GenerateSubtasks(t.Context(), 1)
	require.NoError(t, err)
	require.Contains(t, subtasks[0].Description, "no exact-command allowlist")
	require.Contains(t, subtasks[0].Description, input, "the execution agent must receive the actual operator intent, not a generic placeholder")
	fp.db = constrainedOwnerDB{task: database.Task{ID: 1, FlowID: 22, Input: input}}
	_, err = fp.GenerateSubtasks(t.Context(), 1)
	require.Error(t, err, "instructions from another flow cannot be substituted")
	fp.db = constrainedOwnerDB{err: fmt.Errorf("task unavailable")}
	_, err = fp.GenerateSubtasks(t.Context(), 1)
	require.Error(t, err)
}

func TestConstrainedFlowPreservesScopeAndAvoidsResearchPlanning(t *testing.T) {
	cfg := &config.Config{TerminalBackend: "host-ssh", HostSSHStartDir: "/home/assessment-user"}
	input := "Use only the original Kali host terminal. External search and external browser navigation are disabled. Target http://127.0.0.1:3000\nRun exactly:\nwhoami\nhostname\nThen stop and report"
	functions := tools.InputToolPolicy(input, nil)
	executor, err := tools.NewFlowToolsExecutor(nil, cfg, nil, functions, 1, 17)
	require.NoError(t, err)
	fp := newFlowProvider()
	fp.cfg = cfg
	fp.executor = executor
	chain := []llms.MessageContent{llms.TextParts(llms.ChatMessageTypeSystem, "old orchestration instructions"), llms.TextParts(llms.ChatMessageTypeHuman, input)}
	constrained := fp.constrainTerminalChain(chain)
	require.Equal(t, chain[1], constrained[1])
	require.NotEqual(t, chain[0], constrained[0])
	subtasks, err := fp.GenerateSubtasks(t.Context(), 1)
	require.NoError(t, err)
	require.Len(t, subtasks, 1)
	require.Contains(t, subtasks[0].Description, "whoami\nhostname")
	require.False(t, strings.Contains(strings.ToLower(subtasks[0].Title), "research"))
	require.Equal(t, "old orchestration instructions", chain[0].Parts[0].(llms.TextContent).Text)
}

func TestExplicitDiagnosticFlowUsesOneStaticSubtaskAndNoResearchPrompt(t *testing.T) {
	input := "run comand whoami"
	cfg := &config.Config{TerminalBackend: "host-ssh"}
	executor, err := tools.NewFlowToolsExecutor(
		constrainedOwnerDB{},
		cfg,
		nil,
		tools.InputToolPolicy(input, nil),
		1,
		21,
	)
	require.NoError(t, err)

	fp := newFlowProvider()
	fp.cfg = cfg
	fp.executor = executor
	fp.flowID = 21
	fp.db = constrainedOwnerDB{task: database.Task{ID: 1, FlowID: 21, Input: input}}

	subtasks, err := fp.GenerateSubtasks(t.Context(), 1)
	require.NoError(t, err)
	require.Len(t, subtasks, 1)
	require.Contains(t, subtasks[0].Description, "whoami")
	require.NotContains(t, strings.ToLower(subtasks[0].Description), "research")

	chain := fp.constrainTerminalChain([]llms.MessageContent{
		llms.TextParts(llms.ChatMessageTypeSystem, "ordinary planner instructions"),
		llms.TextParts(llms.ChatMessageTypeHuman, input),
	})
	prompt := chain[0].Parts[0].(llms.TextContent).Text
	require.Contains(t, prompt, "at most once")
	require.Contains(t, prompt, "Approved command:")
	require.NotContains(t, prompt, "ordinary planner instructions")
	require.NotContains(t, prompt, "web research")
	require.Equal(t, input, chain[1].Parts[0].(llms.TextContent).Text)
}

func TestExplicitDiagnosticSkipsTaskTitleModelCall(t *testing.T) {
	cfg := &config.Config{TerminalBackend: "host-ssh"}
	executor, err := tools.NewFlowToolsExecutor(
		constrainedOwnerDB{},
		cfg,
		nil,
		tools.InputToolPolicy("run comand whoami", nil),
		1,
		21,
	)
	require.NoError(t, err)

	fp := newFlowProvider()
	fp.cfg = cfg
	fp.executor = executor

	title, err := fp.GetTaskTitle(t.Context(), "run comand whoami")
	require.NoError(t, err)
	require.Equal(t, "Run host diagnostic command", title)
}

func TestExplicitDiagnosticPrepareAgentChainSkipsExecutionContextModelCall(t *testing.T) {
	cfg := &config.Config{TerminalBackend: "host-ssh"}
	executor, err := tools.NewFlowToolsExecutor(
		constrainedOwnerDB{},
		cfg,
		nil,
		tools.InputToolPolicy("run comand whoami", nil),
		1,
		21,
	)
	require.NoError(t, err)

	db := &diagnosticChainDB{}
	fp := newFlowProvider()
	fp.cfg = cfg
	fp.db = db
	fp.executor = executor
	fp.flowID = 21
	fp.Provider = mock.NewProvider(provider.ProviderMistral, "custom", "local-model")

	msgChainID, err := fp.PrepareAgentChain(t.Context(), 11, 12)
	require.NoError(t, err)
	require.Equal(t, int64(77), msgChainID)
	require.Equal(t, int64(12), db.contextParam.ID)
	require.Contains(t, db.contextParam.Context, "single-command")
	require.Equal(t, database.MsgchainTypePrimaryAgent, db.chainParam.Type)
	require.Equal(t, int64(21), db.chainParam.FlowID)
	require.Equal(t, int64(11), db.chainParam.TaskID.Int64)
	require.Equal(t, int64(12), db.chainParam.SubtaskID.Int64)

	var chain []llms.MessageContent
	require.NoError(t, json.Unmarshal(db.chainParam.Chain, &chain))
	require.Len(t, chain, 2)
}

func TestPolicyAndContextBudgetRefusalsAreNotRetried(t *testing.T) {
	for _, refusal := range []error{tools.ErrToolPolicyBlocked, provider.ErrContextBudget} {
		t.Run(refusal.Error(), func(t *testing.T) {
			calls := 0
			_, err := retryTransient(context.Background(), time.Millisecond, func() (string, error) {
				calls++
				return "", fmt.Errorf("wrapped refusal: %w", refusal)
			})
			require.ErrorIs(t, err, refusal)
			require.Equal(t, 1, calls)
		})
	}
}
