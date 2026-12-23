package services

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/gin-gonic/gin"
	"io"
	"net"
	"os"
	"hexbounty/pkg/server/response"
	"hexbounty/pkg/tools"
	"strconv"
	"strings"
)

// Registered only on operator browser routes, never on the MCP assessment routes.
func (s *HexWorkspaceService) OperatorTerminal(c *gin.Context) {
	run, who, ok := s.labIdentity(c)
	if !ok {
		return
	}
	var req struct {
		Cwd         string         `json:"cwd,omitempty"`
		Shell       string         `json:"shell,omitempty"`
		Offset      int64          `json:"offset,omitempty"`
		Application string         `json:"application,omitempty"`
		Operation   string         `json:"operation,omitempty"`
		Parameters  map[string]any `json:"parameters,omitempty"`
		Action      string         `json:"action"`
		SessionID   string         `json:"sessionId,omitempty"`
		Data        string         `json:"data,omitempty"`
		Nonce       string         `json:"nonce,omitempty"`
		Cols        int            `json:"cols,omitempty"`
		Rows        int            `json:"rows,omitempty"`
		Timeout     int            `json:"timeoutSeconds,omitempty"`
		Consent     bool           `json:"consent,omitempty"`
	}
	if strictLabJSON(c, &req) != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
		return
	}
	// Authentication establishes owner identity; browser JSON cannot select a tenant/account.
	allowed := map[string]bool{"privileged": true, "native": true, "control-center": true, "report": true, "applications": true, "bridge": true, "create": true, "list": true, "read": true, "input": true, "resize": true, "cancel": true}
	if !allowed[req.Action] {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
		return
	}
	if req.Action == "privileged" {
		if !protectedOperatorHTTPS(c) {
			c.JSON(403, gin.H{"error": "Separate privileged approvals require the trusted HTTPS origin"})
			return
		}
		c.Header("Cache-Control", "no-store")
	}
	if req.Action == "native" {
		if !protectedOperatorHTTPS(c) {
			c.JSON(403, gin.H{"error": "Native operator terminals require the trusted HTTPS application origin"})
			return
		}
		nativeActions := map[string]bool{"status": true, "create": true, "list": true, "read": true, "input": true, "resize": true, "cancel": true, "report": true}
		if !nativeActions[req.Operation] {
			response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
			return
		}
		c.Header("Cache-Control", "no-store")
	}
	encoded, _ := json.Marshal(req)
	args := map[string]any{}
	_ = json.Unmarshal(encoded, &args)
	args["identity"] = who
	if req.Action == "native" && req.Operation == "report" {
		if !req.Consent {
			response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
			return
		}
		args["operation"] = "read"
	}
	if req.Action == "report" {
		args["action"] = "read"
	}
	if req.Action == "control-center" && req.Operation == "report" {
		args["operation"] = "receipt"
	}
	result, err := tools.CallKaliOperator(c.Request.Context(), args)
	if err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	if req.Action == "native" && req.Operation == "report" {
		s.createNativeTerminalMetadataReport(c, run.ID, run.Target, result)
		return
	}
	if req.Action == "control-center" && req.Operation == "report" {
		s.createApplicationReceiptReport(c, run.ID, run.Target, result, req.Parameters)
		return
	}
	if req.Action == "report" {
		var terminal struct {
			Session struct {
				ID       string `json:"id"`
				Status   string `json:"status"`
				ExitCode *int   `json:"exitCode"`
			} `json:"session"`
			Output string `json:"output"`
			SHA    string `json:"sha256"`
		}
		if json.Unmarshal(result, &terminal) != nil || terminal.Session.ID == "" || terminal.Session.Status == "running" {
			response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
			return
		}
		checksum := sha256.Sum256(result)
		redactedChecksum := sha256.Sum256([]byte(terminal.Output))
		evidenceID := "terminal-evidence:" + terminal.Session.ID
		op := map[string]any{"id": "terminal-" + terminal.Session.ID, "tool": "operator_terminal", "status": terminal.Session.Status, "result": map[string]any{"evidenceId": evidenceID, "stdout": terminal.Output, "sha256": terminal.SHA, "evidenceChecksum": hex.EncodeToString(redactedChecksum[:]), "snapshotSha256": hex.EncodeToString(checksum[:]), "exitCode": terminal.Session.ExitCode, "vulnerabilityAsserted": false}}
		encoded, _ := json.Marshal(op)
		if err := s.persistLabOperation(c, run.ID, encoded); err != nil {
			response.Error(c, response.ErrInternal, err)
			return
		}
		preview := terminal.Output
		if len(preview) > 2000 {
			preview = preview[:2000]
		}
		body, _ := json.Marshal(map[string]any{"runId": run.ID, "title": "Operator Kali terminal evidence", "severity": "info", "asset": run.Target, "impact": "Actual operator PTY output only; no vulnerability is asserted.", "reproductionSummary": "Session " + terminal.Session.ID + " · " + terminal.Session.Status + " · SHA-256 " + terminal.SHA + "\n" + preview, "evidence": []string{evidenceID}, "remediation": "Review the full owner-bound terminal receipt; this is not an AI-confirmed vulnerability.", "references": []string{}})
		c.Request.Body = io.NopCloser(strings.NewReader(string(body)))
		c.Request.Header.Set("Content-Type", "application/json")
		c.Request.Header.Set("Idempotency-Key", "terminal-report-"+hexReportHash(string(body)))
		s.CreateReport(c)
		return
	}
	response.Success(c, 200, json.RawMessage(result))
}

func (s *HexWorkspaceService) KaliCapabilities(c *gin.Context) {
	limit, err := strconv.Atoi(c.DefaultQuery("limit", "100"))
	if err != nil || limit < 1 || limit > 100 {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
		return
	}
	offset, err := strconv.Atoi(c.DefaultQuery("offset", "0"))
	if err != nil || offset < 0 || offset > 20000 {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
		return
	}
	args := map[string]any{"query": c.Query("query"), "category": c.Query("category"), "limit": limit, "offset": offset}
	result, err := tools.DiscoverKaliCapabilities(c.Request.Context(), args)
	if err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	response.Success(c, 200, result)
}

// The HTTP listener cannot carry native terminal credentials. A forwarded TLS
// claim is accepted only from the pinned candidate proxy and configured origin.
func protectedOperatorHTTPS(c *gin.Context) bool {
	origin := c.GetHeader("Origin")
	validOrigin := false
	for _, v := range strings.Split(os.Getenv("HEXB_DEV_AUTO_LOGIN_ORIGINS"), ",") {
		if strings.HasPrefix(v, "https://") && origin == v {
			validOrigin = true
		}
	}
	if !validOrigin {
		return false
	}
	if c.Request.TLS != nil {
		return true
	}
	peer, _, err := net.SplitHostPort(c.Request.RemoteAddr)
	return err == nil && os.Getenv("HEXB_DEV_CANDIDATE") == "true" && peer == os.Getenv("HEXB_DEV_AUTO_LOGIN_PROXY_IP") && c.GetHeader("X-Forwarded-Proto") == "https"
}

func (s *HexWorkspaceService) createNativeTerminalMetadataReport(c *gin.Context, runID, target string, raw json.RawMessage) {
	var receipt struct {
		Session struct {
			ID       string `json:"id"`
			Role     string `json:"role"`
			UID      int    `json:"executionUid"`
			Status   string `json:"status"`
			ExitCode *int   `json:"exitCode"`
			Shell    string `json:"shell"`
			Bytes    int    `json:"bytes"`
		} `json:"session"`
	}
	if json.Unmarshal(raw, &receipt) != nil || receipt.Session.ID == "" || receipt.Session.Status == "running" {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
		return
	}
	// Never copy the native transcript, stdin or input hashes into persistence.
	metadata, _ := json.Marshal(receipt.Session)
	sum := sha256.Sum256(metadata)
	evidenceID := "native-terminal-metadata:" + receipt.Session.ID
	op, _ := json.Marshal(map[string]any{"id": "native-" + receipt.Session.ID, "tool": "native_operator_terminal", "status": receipt.Session.Status, "result": map[string]any{"evidenceId": evidenceID, "executionUid": receipt.Session.UID, "privilegeCategory": "operator-user", "exitCode": receipt.Session.ExitCode, "stdout": "Native operator transcript is ephemeral and was not persisted.", "metadata": receipt.Session, "evidenceChecksum": hex.EncodeToString(sum[:]), "vulnerabilityAsserted": false}})
	if err := s.persistLabOperation(c, runID, op); err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	body, _ := json.Marshal(map[string]any{"runId": runID, "title": "Native operator terminal session metadata", "severity": "info", "asset": target, "impact": "Human operator session metadata only. No transcript or credential captured, no vulnerability asserted.", "reproductionSummary": string(metadata), "evidence": []string{evidenceID, "Metadata SHA-256 " + hex.EncodeToString(sum[:])}, "remediation": "Review approved typed-tool evidence for assessment conclusions; native terminal output was not recorded.", "references": []string{}})
	c.Request.Body = io.NopCloser(strings.NewReader(string(body)))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.Header.Set("Idempotency-Key", "native-terminal-"+hexReportHash(string(body)))
	s.CreateReport(c)
}
