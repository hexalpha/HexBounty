package tools

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Host-only names never fall through to exec.Command. Missing configuration fails closed.
func kaliTool(name string) bool {
	switch name {
	case "kali_id", "kali_whoami", "kali_uname", "kali_id_version", "kali_whoami_version", "kali_uname_version":
		return true
	}
	return false
}

type kaliClient struct {
	url, token string
	http       *http.Client
}

func newKaliClient() (*kaliClient, error) {
	return newKaliClientToken(os.Getenv("HEXB_KALI_MCP_TOKEN_FILE"))
}

func newKaliClientToken(tokenPath string) (*kaliClient, error) {
	u, err := url.Parse(os.Getenv("HEXB_KALI_MCP_URL"))
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("host MCP requires a private HTTPS origin")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || (!ip.IsLoopback() && !ip.IsPrivate()) {
		return nil, errors.New("host MCP requires a literal private or loopback IP")
	}
	path := tokenPath
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("host MCP token requires a private regular file")
	}
	token, err := os.ReadFile(path)
	if err != nil || len(bytes.TrimSpace(token)) < 32 {
		return nil, errors.New("host MCP token unavailable")
	}
	pem, err := os.ReadFile(os.Getenv("HEXB_KALI_MCP_CA_FILE"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("host MCP trust certificate unavailable")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	if socket := os.Getenv("HEXB_KALI_MCP_SOCKET"); socket != "" {
		if !strings.HasPrefix(socket, "/") || !ip.IsLoopback() {
			return nil, errors.New("Unix host MCP requires an absolute socket path and loopback TLS identity")
		}
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}
	}
	return &kaliClient{strings.TrimRight(u.String(), "/") + "/mcp", strings.TrimSpace(string(token)), &http.Client{
		Timeout:       10 * time.Second,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

type kaliReply struct {
	JSONRPC string `json:"jsonrpc"`
	ID      string `json:"id"`
	Result  struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
		IsError bool `json:"isError"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		ProtocolVersion string `json:"protocolVersion"`
	} `json:"result"`
	Error json.RawMessage `json:"error"`
}

func (c *kaliClient) rpc(ctx context.Context, id, method string, params any, maxReplyBytes ...int) (kaliReply, error) {
	request := map[string]any{"jsonrpc": "2.0", "method": method, "params": params}
	if id != "" {
		request["id"] = id
	}
	data, _ := json.Marshal(request)
	req, err := http.NewRequestWithContext(ctx, "POST", c.url, bytes.NewReader(data))
	if err != nil {
		return kaliReply{}, errors.New("invalid host MCP request")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return kaliReply{}, errors.New("verified host MCP transport failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return kaliReply{}, fmt.Errorf("host MCP returned HTTP %d", resp.StatusCode)
	}
	limit := 65536
	if len(maxReplyBytes) > 0 && maxReplyBytes[0] >= 65536 && maxReplyBytes[0] <= 524288 {
		limit = maxReplyBytes[0]
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit+1)))
	if err != nil || len(body) > limit {
		return kaliReply{}, errors.New("host MCP response exceeds limit")
	}
	var reply kaliReply
	if err := json.Unmarshal(body, &reply); err != nil || len(reply.Error) > 0 || reply.Result.IsError || (id != "" && (reply.JSONRPC != "2.0" || reply.ID != id)) {
		return kaliReply{}, errors.New("host MCP rejected request")
	}
	return reply, nil
}
func executeKaliAssessment(ctx context.Context, command []string) AssessmentExecutionResult {
	started := time.Now()
	result := AssessmentExecutionResult{ExitCode: -1}
	fail := func(err error) AssessmentExecutionResult {
		result.Stderr = err.Error()
		result.Duration = time.Since(started)
		return result
	}
	if len(command) != 3 || command[0] != "@kali-mcp" || !kaliTool(command[1]) || command[2] != "localhost" {
		return fail(errors.New("invalid fixed host command"))
	}
	client, err := newKaliClient()
	if err != nil {
		return fail(err)
	}
	defer client.http.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	init, err := client.rpc(ctx, "init", "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "hexbounty-controller", "version": "5.8"}})
	if err != nil {
		return fail(err)
	}
	if init.Result.ProtocolVersion != "2025-06-18" {
		return fail(errors.New("unsupported host MCP protocol"))
	}
	if _, err = client.rpc(ctx, "", "notifications/initialized", map[string]any{}); err != nil {
		return fail(err)
	}
	listing, err := client.rpc(ctx, "list", "tools/list", map[string]any{})
	if err != nil {
		return fail(err)
	}
	found := false
	for _, tool := range listing.Result.Tools {
		if tool.Name == command[1] {
			found = true
		}
	}
	if !found {
		return fail(errors.New("host MCP does not advertise requested adapter"))
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return fail(errors.New("request identity unavailable"))
	}
	rid := hex.EncodeToString(nonce[:])
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			cleanup, stop := context.WithTimeout(context.Background(), 2*time.Second)
			defer stop()
			_, _ = client.rpc(cleanup, "", "notifications/cancelled", map[string]string{"requestId": rid})
		case <-done:
		}
	}()
	reply, err := client.rpc(ctx, rid, "tools/call", map[string]any{"name": command[1], "arguments": map[string]string{"target": "localhost"}})
	close(done)
	if err != nil {
		return fail(err)
	}
	if len(reply.Result.Content) != 1 || reply.Result.Content[0].Type != "text" {
		return fail(errors.New("invalid host MCP content"))
	}
	var output struct {
		Stdout       string `json:"stdout"`
		Stderr       string `json:"stderr"`
		ExitCode     int    `json:"exitCode"`
		EffectiveUID *int   `json:"effectiveUid"`
		Location     string `json:"executionLocation"`
		Status       string `json:"status"`
	}
	if json.Unmarshal([]byte(reply.Result.Content[0].Text), &output) != nil || output.EffectiveUID == nil || *output.EffectiveUID == 0 || output.Location != "kali-host" || len(output.Stdout) > 16384 || len(output.Stderr) > 16384 {
		return fail(errors.New("invalid or privileged host MCP result"))
	}
	if output.ExitCode == 0 && output.Status != "complete" {
		return fail(errors.New("incomplete host MCP execution"))
	}
	return AssessmentExecutionResult{Stdout: output.Stdout, Stderr: output.Stderr, ExitCode: output.ExitCode, Duration: time.Since(started)}
}
