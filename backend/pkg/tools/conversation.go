package tools

// Conversation inference deliberately has no tool-call or execution API.
import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ConversationModel struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Provider      string `json:"provider"`
	Vision        bool   `json:"vision"`
	ContextWindow int    `json:"contextWindow"`
	Streaming     bool   `json:"streaming"`
	Default       bool   `json:"default"`
}
type ConversationImage struct {
	Data string `json:"data"`
	MIME string `json:"mime"`
}
type ConversationMessage struct {
	Role    string              `json:"role"`
	Content string              `json:"content"`
	Images  []ConversationImage `json:"images,omitempty"`
}
type ConversationRequest struct {
	Model         string                `json:"model"`
	Messages      []ConversationMessage `json:"messages"`
	ContextTokens int                   `json:"contextTokens"`
	MaxTokens     int                   `json:"maxTokens"`
}
type ConversationChunk struct {
	Truncated       bool   `json:"truncated,omitempty"`
	Delta           string `json:"delta"`
	Done            bool   `json:"done"`
	Error           string `json:"error,omitempty"`
	PromptTokens    int    `json:"promptTokens,omitempty"`
	OutputTokens    int    `json:"outputTokens,omitempty"`
	GenerationNanos int64  `json:"generationNanos,omitempty"`
	LoadNanos       int64  `json:"loadNanos,omitempty"`
	PromptEvalNanos int64  `json:"promptEvalNanos,omitempty"`
}

var (
	conversationClientMu sync.Mutex
	conversationClient   *kaliClient
)

func getConversationClient() (*kaliClient, error) {
	conversationClientMu.Lock()
	defer conversationClientMu.Unlock()
	if conversationClient != nil {
		return conversationClient, nil
	}
	client, err := newKaliClient()
	if err != nil {
		return nil, err
	}
	seconds, err := strconv.Atoi(os.Getenv("HEXB_CHAT_REQUEST_TIMEOUT_SECONDS"))
	if err != nil || seconds == 0 {
		seconds = 600
	}
	if seconds < 30 {
		seconds = 30
	}
	if seconds > 600 {
		seconds = 600
	}
	client.http.Timeout = time.Duration(seconds+5) * time.Second
	conversationClient = client
	return conversationClient, nil
}

func conversationHTTP(ctx context.Context, path string, body any) (*http.Response, func(), error) {
	client, err := getConversationClient()
	if err != nil {
		return nil, func() {}, err
	}
	// Keep the authenticated TLS transport alive across turns. Closing each
	// response body returns its connection to the transport's idle pool.
	cleanup := func() {}
	data, err := json.Marshal(body)
	if err != nil {
		cleanup()
		return nil, func() {}, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimSuffix(client.url, "/mcp")+path, bytes.NewReader(data))
	if err != nil {
		cleanup()
		return nil, func() {}, err
	}
	req.Header.Set("Authorization", "Bearer "+client.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.http.Do(req)
	if err != nil {
		cleanup()
		return nil, func() {}, errors.New("authenticated local inference transport unavailable")
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		cleanup()
		return nil, func() {}, errors.New("local conversation service unavailable or busy")
	}
	return resp, cleanup, nil
}
func DiscoverConversationModels(ctx context.Context) ([]ConversationModel, error) {
	resp, cleanup, err := conversationHTTP(ctx, "/chat/models", map[string]any{})
	if err != nil {
		return nil, err
	}
	defer cleanup()
	defer resp.Body.Close()
	var result struct {
		Models []ConversationModel `json:"models"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 262144)).Decode(&result)
	if err != nil {
		return nil, errors.New("invalid local model discovery")
	}
	return result.Models, nil
}
func StreamConversation(ctx context.Context, body ConversationRequest, emit func(ConversationChunk) error) error {
	resp, cleanup, err := conversationHTTP(ctx, "/chat/stream", body)
	if err != nil {
		return err
	}
	defer cleanup()
	defer resp.Body.Close()
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 4096), 65536)
	total := 0
	for scanner.Scan() {
		var part ConversationChunk
		if json.Unmarshal(scanner.Bytes(), &part) != nil {
			return errors.New("invalid inference stream")
		}
		if part.Error != "" {
			if part.Error == "Connection to local model interrupted" || part.Error == "Generation ended without a completion marker" || part.Error == "Local model request timed out" || part.Error == "Model rejected context or output settings" || part.Error == "Local model is unavailable" {
				return errors.New(part.Error)
			}
			return errors.New("local generation ended before completion")
		}
		total += len(part.Delta)
		if total > 65536 {
			return errors.New("generation output limit exceeded")
		}
		if err := emit(part); err != nil {
			return err
		}
		if part.Done {
			return nil
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.New("inference stream ended without completion")
}

// Document parsing is fixed to networkless, empty-home host parser workers.
func ConversationDocument(ctx context.Context, operation string, body any) (json.RawMessage, error) {
	if operation != "extract" && operation != "report" {
		return nil, errors.New("unsupported document operation")
	}
	resp, cleanup, err := conversationHTTP(ctx, "/document/"+operation, body)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 5*1024*1024+1))
	if err != nil || len(raw) > 5*1024*1024 || !json.Valid(raw) {
		return nil, errors.New("document response invalid or exceeds limit")
	}
	return raw, nil
}
