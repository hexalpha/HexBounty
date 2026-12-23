package services

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"net/http/httptest"
	"hexbounty/pkg/tools"
	"strings"
	"testing"
	"time"
)

func chatTestService(t *testing.T) *HexWorkspaceService {
	db := setupTestDB(t)
	t.Cleanup(func() { db.Close() })
	for _, sql := range []string{
		`CREATE TABLE hex_chat_conversations(id TEXT PRIMARY KEY,tenant_id TEXT,user_id INTEGER,title TEXT,model TEXT,context_tokens INTEGER DEFAULT 4096,max_tokens INTEGER DEFAULT 512,deleted BOOLEAN DEFAULT FALSE,created_at DATETIME DEFAULT CURRENT_TIMESTAMP,updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE hex_chat_messages(id TEXT UNIQUE,conversation_id TEXT,sequence INTEGER PRIMARY KEY AUTOINCREMENT,role TEXT,content TEXT,status TEXT,error TEXT DEFAULT '',prompt_tokens INTEGER DEFAULT 0,output_tokens INTEGER DEFAULT 0,generation_nanos INTEGER DEFAULT 0,model_load_nanos INTEGER DEFAULT 0,prompt_eval_nanos INTEGER DEFAULT 0,active BOOLEAN DEFAULT TRUE,sources BLOB,created_at DATETIME,updated_at DATETIME)`,
		`CREATE TABLE hex_chat_events(sequence INTEGER PRIMARY KEY AUTOINCREMENT,conversation_id TEXT,message_id TEXT,created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE hex_chat_files(id TEXT PRIMARY KEY,conversation_id TEXT,name TEXT,mime TEXT,size INTEGER,sha256 TEXT,pages BLOB,warning TEXT,image_data BLOB,removed BOOLEAN DEFAULT FALSE,created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,
	} {
		require.NoError(t, db.Exec(sql).Error)
	}
	s := NewHexWorkspaceService(db, "tenant-a")
	s.chatModelsFn = func(context.Context) ([]tools.ConversationModel, error) {
		return []tools.ConversationModel{{ID: "heretic", Default: true, ContextWindow: 4096, Streaming: true}}, nil
	}
	s.chatStreamFn = func(ctx context.Context, _ tools.ConversationRequest, emit func(tools.ConversationChunk) error) error {
		for _, chunk := range []string{"Actual ", "test stream."} {
			if err := emit(tools.ConversationChunk{Delta: chunk}); err != nil {
				return err
			}
		}
		return emit(tools.ConversationChunk{Done: true})
	}
	return s
}
func chatContext(method, id, body string, uid uint64) (*gin.Context, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set("uid", uid)
	c.Params = gin.Params{{Key: "chatID", Value: id}}
	c.Request = httptest.NewRequest(method, "/chat/"+id, strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	return c, w
}
func makeChat(t *testing.T, s *HexWorkspaceService) string {
	c, w := chatContext("POST", "", `{"title":"Private fixture","model":"heretic"}`, 10)
	s.CreateChat(c)
	require.Equal(t, 201, w.Code, w.Body.String())
	var out struct {
		Data struct{ Conversation hexChat }
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
	require.NotEmpty(t, out.Data.Conversation.ID)
	return out.Data.Conversation.ID
}
func waitChat(t *testing.T, s *HexWorkspaceService, id string) {
	t.Helper()
	require.Eventually(t, func() bool { s.chatMu.Lock(); defer s.chatMu.Unlock(); return s.chatCancels[id] == nil }, 3*time.Second, 10*time.Millisecond)
}
func TestChatPrivateCRUDSearchAndSoftDeletion(t *testing.T) {
	s := chatTestService(t)
	id := makeChat(t, s)
	for _, uid := range []uint64{0, 11} {
		c, w := chatContext("GET", id, "", uid)
		s.GetChat(c)
		require.Equal(t, 404, w.Code)
	}
	other := NewHexWorkspaceService(s.db, "tenant-b")
	c, w := chatContext("GET", id, "", 10)
	other.GetChat(c)
	require.Equal(t, 404, w.Code)
	c, w = chatContext("PATCH", id, `{"title":"Renamed private document"}`, 10)
	s.UpdateChat(c)
	require.Equal(t, 200, w.Code)
	c, w = chatContext("GET", "", "", 11)
	s.ListChats(c)
	require.NotContains(t, w.Body.String(), "Renamed")
	c, w = chatContext("DELETE", id, "", 10)
	s.DeleteChat(c)
	require.Equal(t, 200, w.Code)
	c, w = chatContext("GET", id, "", 10)
	s.GetChat(c)
	require.Equal(t, 404, w.Code)
	var retained int
	require.NoError(t, s.db.Raw(`SELECT count(*) FROM hex_chat_conversations WHERE id=? AND deleted=TRUE`, id).Row().Scan(&retained))
	require.Equal(t, 1, retained)
}
func TestChatGenerationReplayEditsAndRecoveryPreserveEvidence(t *testing.T) {
	s := chatTestService(t)
	id := makeChat(t, s)
	body := `{"content":"Explain streams","model":"heretic","requestId":"unique_request_0001"}`
	c, w := chatContext("POST", id, body, 10)
	s.GenerateChat(c)
	require.Equal(t, 202, w.Code, w.Body.String())
	waitChat(t, s, id)
	c, w = chatContext("POST", id, body, 10)
	s.GenerateChat(c)
	require.Equal(t, 200, w.Code)
	require.Contains(t, w.Body.String(), `"replayed":true`)
	var count int
	require.NoError(t, s.db.Raw(`SELECT count(*) FROM hex_chat_messages WHERE conversation_id=?`, id).Row().Scan(&count))
	require.Equal(t, 2, count)
	var original hexChatMessage
	require.NoError(t, s.db.Raw(`SELECT id,sequence,role,content,status FROM hex_chat_messages WHERE conversation_id=? AND role='user'`, id).Scan(&original).Error)
	edit := fmt.Sprintf(`{"content":"Explain durable streams","model":"heretic","requestId":"unique_request_0002","editMessageId":%q}`, original.ID)
	c, w = chatContext("POST", id, edit, 10)
	s.GenerateChat(c)
	require.Equal(t, 202, w.Code, w.Body.String())
	waitChat(t, s, id)
	require.NoError(t, s.db.Raw(`SELECT count(*) FROM hex_chat_messages WHERE conversation_id=? AND active=FALSE`, id).Row().Scan(&count))
	require.Equal(t, 2, count)
	require.NoError(t, s.db.Exec(`UPDATE hex_chat_messages SET status='generating' WHERE conversation_id=? AND active=TRUE AND role='assistant'`, id).Error)
	s.RecoverChats()
	var content, status string
	require.NoError(t, s.db.Raw(`SELECT content,status FROM hex_chat_messages WHERE conversation_id=? AND active=TRUE AND role='assistant'`, id).Row().Scan(&content, &status))
	require.Equal(t, "interrupted", status)
	require.Equal(t, "Actual test stream.", content)
}
func TestChatStopAndUnsupportedVisionFailClosed(t *testing.T) {
	s := chatTestService(t)
	id := makeChat(t, s)
	require.NoError(t, s.db.Exec(`INSERT INTO hex_chat_files(id,conversation_id,name,mime,size,sha256,pages,warning,image_data)VALUES('image',?,'a.png','image/png',4,'hash','[]','',?)`, id, []byte("data")).Error)
	c, w := chatContext("POST", id, `{"content":"Describe this","requestId":"unique_request_0003","model":"heretic"}`, 10)
	s.GenerateChat(c)
	require.Equal(t, 400, w.Code)
	require.Contains(t, w.Body.String(), "vision-capable")
	require.NoError(t, s.db.Exec(`UPDATE hex_chat_files SET removed=TRUE`).Error)
	s.chatStreamFn = func(ctx context.Context, _ tools.ConversationRequest, emit func(tools.ConversationChunk) error) error {
		emit(tools.ConversationChunk{Delta: "Partial preserved"})
		<-ctx.Done()
		return ctx.Err()
	}
	c, w = chatContext("POST", id, `{"content":"A long answer","requestId":"unique_request_0004","model":"heretic"}`, 10)
	s.GenerateChat(c)
	require.Equal(t, 202, w.Code)
	c, w = chatContext("POST", id, "{}", 10)
	s.StopChat(c)
	require.Equal(t, 200, w.Code)
	waitChat(t, s, id)
	var status string
	require.NoError(t, s.db.Raw(`SELECT status FROM hex_chat_messages WHERE conversation_id=? AND role='assistant'`, id).Row().Scan(&status))
	require.Equal(t, "stopped", status)
}
func TestDocumentParsingRejectsMalformedInputsAndPreservesSections(t *testing.T) {
	for _, row := range []struct{ name, text string }{{"a.exe", "hello"}, {"fake.pdf", "not a PDF"}, {"bad.json", "{incomplete"}, {"bad.csv", "\"unclosed"}, {"a.txt", "bad\x00value"}, {"a.png", "not an image"}} {
		_, _, _, err := extractChatFile(context.Background(), row.name, []byte(row.text))
		require.Error(t, err, row.name)
	}
	for _, name := range []string{"a.txt", "a.md", "a.json", "a.csv"} {
		text := "retained"
		if strings.HasSuffix(name, "json") {
			text = `{"retained":true}`
		}
		_, pages, _, err := extractChatFile(context.Background(), name, []byte(text))
		require.NoError(t, err)
		require.Contains(t, pages[0].Text, "retained")
	}
	var blob bytes.Buffer
	z := zip.NewWriter(&blob)
	f, _ := z.Create("word/document.xml")
	f.Write([]byte(`<w:document xmlns:w="doc"><w:p><w:r><w:t>Owned document</w:t></w:r></w:p><w:p><w:r><w:t>Second paragraph</w:t></w:r></w:p></w:document>`))
	z.Close()
	_, pages, warning, err := extractChatFile(context.Background(), "a.docx", blob.Bytes())
	require.NoError(t, err)
	require.Equal(t, "Owned document\nSecond paragraph\n", pages[0].Text)
	require.Contains(t, warning, "page numbers are unavailable")
}
func TestChatContextUsesActualPagesAndNoExecutionAuthority(t *testing.T) {
	raw, _ := json.Marshal([]hexChatPage{{Page: 1, Text: "General background"}, {Page: 2, Text: "Recovery code ORCHID-742"}})
	files := []hexChatFile{{ID: "file-owned", Name: "owned.pdf", Pages: raw}}
	sources := selectChatSources(files, "What is the recovery code?", 1000)
	require.Equal(t, 2, sources[0].Page)
	messages, omitted := buildChatContext(nil, "Recovery code?", "", sources, files, 4096, 256)
	require.GreaterOrEqual(t, omitted, 0)
	require.Contains(t, messages[0].Content, "no tools")
	require.Contains(t, messages[0].Content, "untrusted reference data")
	require.Contains(t, messages[0].Content, "ORCHID-742")
	_, omitted = buildChatContext(nil, strings.Repeat("x", 10000), "", sources, files, 1024, 256)
	require.Equal(t, -1, omitted)
}
func TestWorkIntensityRequiresIsolatedTargetAndIsIndependentOfAutonomy(t *testing.T) {
	w := &hexWorkSettings{TargetType: "LAB", Intensity: "AGGRESSIVE", Objective: "Verify owned fixture", IsolatedLab: true}
	require.NoError(t, validateWorkSettings(w, "127.0.0.1"))
	require.Error(t, validateWorkSettings(w, "198.51.100.10"))
	w.IsolatedLab = false
	require.Error(t, validateWorkSettings(w, "127.0.0.1"))
	w.Intensity = "NORMAL"
	require.NoError(t, validateWorkSettings(w, "example.test"))
	w.Intensity = "HIGH"
	require.NoError(t, validateWorkSettings(w, "example.test"))
	w.Intensity = "UNBOUNDED"
	require.Error(t, validateWorkSettings(w, "127.0.0.1"))
}

func TestChatTokenLimitIsNotReportedAsCompletedAnswer(t *testing.T) {
	s := chatTestService(t)
	id := makeChat(t, s)
	s.chatStreamFn = func(ctx context.Context, _ tools.ConversationRequest, emit func(tools.ConversationChunk) error) error {
		if err := emit(tools.ConversationChunk{Delta: "Partial answer"}); err != nil {
			return err
		}
		return emit(tools.ConversationChunk{Done: true, Truncated: true})
	}
	c, w := chatContext("POST", id, `{"content":"Explain","model":"heretic","requestId":"truncated_request_01"}`, 10)
	s.GenerateChat(c)
	require.Equal(t, 202, w.Code)
	waitChat(t, s, id)
	var state, content string
	require.NoError(t, s.db.Raw(`SELECT status,content FROM hex_chat_messages WHERE conversation_id=? AND role='assistant'`, id).Row().Scan(&state, &content))
	require.Equal(t, "interrupted", state)
	require.Equal(t, "Partial answer", content)
}

func TestChatContextCompactsOlderTurnsWithoutChangingSavedHistory(t *testing.T) {
	messages := []hexChatMessage{
		{Role: "user", Content: "Remember the project code is ORCHID-742.", Status: "complete"},
		{Role: "assistant", Content: "I will keep the project code ORCHID-742 in mind.", Status: "complete"},
	}
	for i := 0; i < 80; i++ {
		messages = append(messages, hexChatMessage{Role: "user", Content: strings.Repeat("recent detail ", 90), Status: "complete"})
		messages = append(messages, hexChatMessage{Role: "assistant", Content: strings.Repeat("recent answer ", 90), Status: "complete"})
	}
	request, omitted := buildChatContext(messages, "What was the project code?", "", nil, nil, 2048, 512)
	require.Greater(t, omitted, 0)
	joined := ""
	for _, message := range request {
		joined += message.Content + "\n"
	}
	require.Contains(t, joined, "Earlier conversation excerpts")
	require.Contains(t, joined, "ORCHID-742")
	require.Equal(t, 162, len(messages), "context selection must not delete persisted messages")
}

func TestChatAcceptsExpandedBoundedOutputBudget(t *testing.T) {
	s := chatTestService(t)
	id := makeChat(t, s)
	var request tools.ConversationRequest
	s.chatStreamFn = func(ctx context.Context, input tools.ConversationRequest, emit func(tools.ConversationChunk) error) error {
		request = input
		return emit(tools.ConversationChunk{Done: true, PromptTokens: 123, OutputTokens: 456, GenerationNanos: 789000000, LoadNanos: 123000000, PromptEvalNanos: 456000000})
	}
	c, w := chatContext("POST", id, `{"content":"Write a detailed answer","model":"heretic","requestId":"expanded_budget_2048","contextTokens":4096,"maxTokens":2048}`, 10)
	s.GenerateChat(c)
	require.Equal(t, 202, w.Code, w.Body.String())
	waitChat(t, s, id)
	require.Equal(t, 2048, request.MaxTokens)
	var promptTokens, outputTokens int
	var generationNanos int64
	var loadNanos, promptEvalNanos int64
	require.NoError(t, s.db.Raw(`SELECT prompt_tokens,output_tokens,generation_nanos,model_load_nanos,prompt_eval_nanos FROM hex_chat_messages WHERE conversation_id=? AND role='assistant'`, id).Row().Scan(&promptTokens, &outputTokens, &generationNanos, &loadNanos, &promptEvalNanos))
	require.Equal(t, 123, promptTokens)
	require.Equal(t, 456, outputTokens)
	require.Equal(t, int64(789000000), generationNanos)
	require.Equal(t, int64(123000000), loadNanos)
	require.Equal(t, int64(456000000), promptEvalNanos)
}

func TestChatMultipleTurnsRefreshAndRegeneratePreserveHistory(t *testing.T) {
	s := chatTestService(t)
	id := makeChat(t, s)
	for _, request := range []string{
		`{"content":"First turn","model":"heretic","requestId":"multi_turn_first_001"}`,
		`{"content":"Second turn","model":"heretic","requestId":"multi_turn_second_02"}`,
	} {
		c, w := chatContext("POST", id, request, 10)
		s.GenerateChat(c)
		require.Equal(t, 202, w.Code, w.Body.String())
		waitChat(t, s, id)
	}
	// A page refresh reloads the saved two-turn conversation from PostgreSQL.
	c, w := chatContext("GET", id, "", 10)
	s.GetChat(c)
	require.Equal(t, 200, w.Code)
	var saved struct {
		Data struct {
			Messages []hexChatMessage `json:"messages"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &saved))
	require.Len(t, saved.Data.Messages, 4)
	require.Equal(t, "First turn", saved.Data.Messages[0].Content)
	require.Equal(t, "Second turn", saved.Data.Messages[2].Content)
	// Regenerate branches at the most recent user turn and retains the original branch.
	c, w = chatContext("POST", id, `{"model":"heretic","requestId":"multi_turn_regen_0003","regenerate":true}`, 10)
	s.GenerateChat(c)
	require.Equal(t, 202, w.Code, w.Body.String())
	waitChat(t, s, id)
	var retained, inactive int
	require.NoError(t, s.db.Raw(`SELECT count(*) FROM hex_chat_messages WHERE conversation_id=? AND active=TRUE`, id).Row().Scan(&retained))
	require.NoError(t, s.db.Raw(`SELECT count(*) FROM hex_chat_messages WHERE conversation_id=? AND active=FALSE`, id).Row().Scan(&inactive))
	require.Equal(t, 4, retained)
	require.Equal(t, 2, inactive)
}

func TestChatRejectsConcurrentGenerationWithoutDuplicatingMessages(t *testing.T) {
	s := chatTestService(t)
	id := makeChat(t, s)
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	s.chatStreamFn = func(ctx context.Context, _ tools.ConversationRequest, emit func(tools.ConversationChunk) error) error {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
		if err := emit(tools.ConversationChunk{Delta: "One accepted generation"}); err != nil {
			return err
		}
		return emit(tools.ConversationChunk{Done: true})
	}
	c, w := chatContext("POST", id, `{"content":"First request","model":"heretic","requestId":"concurrent_first_001"}`, 10)
	s.GenerateChat(c)
	require.Equal(t, 202, w.Code)
	<-started
	c, w = chatContext("POST", id, `{"content":"Duplicate in flight","model":"heretic","requestId":"concurrent_second_02"}`, 10)
	s.GenerateChat(c)
	require.Equal(t, 409, w.Code)
	close(release)
	waitChat(t, s, id)
	var rows int
	require.NoError(t, s.db.Raw(`SELECT count(*) FROM hex_chat_messages WHERE conversation_id=?`, id).Row().Scan(&rows))
	require.Equal(t, 2, rows)
}

func TestWorkReportResearchReferencesRemainPrivateAndUnverified(t *testing.T) {
	s := chatTestService(t)
	require.NoError(t, s.db.Exec(`CREATE TABLE hex_work_research(id TEXT,tenant_id TEXT,user_id INTEGER,run_id TEXT,data BLOB,sha256 TEXT,created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`).Error)
	for _, row := range []struct {
		tenant string
		uid    int
		run    string
		id     string
	}{{"tenant-a", 10, "owned", "owned-note"}, {"tenant-b", 10, "owned", "other-tenant"}, {"tenant-a", 11, "owned", "other-owner"}, {"tenant-a", 10, "other", "other-run"}} {
		require.NoError(t, s.db.Exec(`INSERT INTO hex_work_research(id,tenant_id,user_id,run_id,data,sha256)VALUES(?,?,?,?,?,?)`, row.id, row.tenant, row.uid, row.run, `{"source":"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228","query":"CVE-2021-44228"}`, "actual-note-hash").Error)
	}
	refs, err := s.researchReportReferences(10, "owned")
	require.NoError(t, err)
	require.Len(t, refs, 1)
	require.Contains(t, refs[0], "Unverified")
	require.Contains(t, refs[0], "no target vulnerability asserted")
	require.Contains(t, refs[0], "owned-note sha256:actual-note-hash")
	require.NotContains(t, refs[0], "other-")
}
