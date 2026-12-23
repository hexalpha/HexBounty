package services

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/gin-gonic/gin"
	"io"
	"hexbounty/pkg/server/response"
	"hexbounty/pkg/tools"
	"strings"
)

func (s *HexWorkspaceService) createApplicationReceiptReport(c *gin.Context, runID, target string, raw json.RawMessage, parameters map[string]any) {
	var receipt struct {
		Application string  `json:"application"`
		Status      string  `json:"status"`
		SHA         string  `json:"sha256"`
		TestedAt    float64 `json:"testedAt"`
	}
	requested, _ := parameters["sha256"].(string)
	if json.Unmarshal(raw, &receipt) != nil || len(requested) != 64 || receipt.SHA != requested || (receipt.Status != "passed" && receipt.Status != "failed") || receipt.TestedAt <= 0 {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
		return
	}
	snapshot := sha256.Sum256(raw)
	evidenceID := "application-evidence:" + receipt.SHA
	status := "complete"
	if receipt.Status == "failed" {
		status = "failed"
	}
	op, _ := json.Marshal(map[string]any{"id": "application-" + receipt.SHA, "tool": "application_" + receipt.Application, "status": status, "result": map[string]any{"evidenceId": evidenceID, "stdout": string(raw), "snapshotSha256": hex.EncodeToString(snapshot[:]), "evidenceChecksum": hex.EncodeToString(snapshot[:]), "receiptSha256": receipt.SHA, "vulnerabilityAsserted": false}})
	if err := s.persistLabOperation(c, runID, op); err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	body, _ := json.Marshal(map[string]any{"runId": runID, "title": "Application connection evidence: " + receipt.Application, "severity": "info", "asset": target, "impact": "Actual local connection observation; no vulnerability is asserted.", "reproductionSummary": fmt.Sprintf("Application %s · %s · tested at %.3f · SHA-256 %s", receipt.Application, receipt.Status, receipt.TestedAt, receipt.SHA), "evidence": []string{evidenceID}, "remediation": "Review the owner-bound connection receipt and application configuration.", "references": []string{}})
	c.Request.Body = io.NopCloser(strings.NewReader(string(body)))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.Header.Set("Idempotency-Key", "application-report-"+receipt.SHA)
	s.CreateReport(c)
}

// Operator receipts live outside the host lab-operation registry. Read their
// tenant/owner/run ledger, rather than sending those IDs to lab_result.
func (s *HexWorkspaceService) operatorEvidence(c *gin.Context, runID string, who map[string]any, id string) {
	var row struct{ Invocation []byte }
	q := s.db.Raw(`SELECT invocation FROM hex_workspace_lab_executions WHERE tenant_id=? AND owner_user_id=? AND run_id=? AND operation_id=?`, s.tenantID, c.GetUint64("uid"), runID, id).Scan(&row)
	if q.Error != nil && !q.RecordNotFound() {
		response.Error(c, response.ErrInternal, nil)
		return
	}
	var op map[string]any
	if len(row.Invocation) == 0 || json.Unmarshal(row.Invocation, &op) != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
		return
	}
	result, _ := op["result"].(map[string]any)
	valid := false
	if strings.HasPrefix(id, "application-") {
		stdout, _ := result["stdout"].(string)
		digest := sha256.Sum256([]byte(stdout))
		valid = hex.EncodeToString(digest[:]) == result["snapshotSha256"]
	} else if digest, ok := result["evidenceChecksum"].(string); ok {
		stdout, _ := result["stdout"].(string)
		actual := sha256.Sum256([]byte(stdout))
		valid = hex.EncodeToString(actual[:]) == digest
	} else {
		raw, err := tools.CallKaliOperator(c.Request.Context(), map[string]any{"identity": who, "action": "read", "sessionId": strings.TrimPrefix(id, "terminal-")})
		var actual map[string]any
		if err == nil && json.Unmarshal(raw, &actual) == nil {
			valid = actual["sha256"] == result["sha256"] && actual["output"] == result["stdout"]
		}
	}
	if !valid {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, nil)
		return
	}
	op["evidenceIntegrityValid"] = true
	response.Success(c, 200, op)
}
