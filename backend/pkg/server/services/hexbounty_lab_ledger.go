package services

import (
	"encoding/json"
	"errors"
	"github.com/gin-gonic/gin"
	"hexbounty/pkg/tools"
)

// Host SQLite owns execution claims; PostgreSQL retains the application ledger
// and full redacted evidence. Recovery reads the host, never redispatches a job.
func (s *HexWorkspaceService) persistLabOperation(c *gin.Context, runID string, raw json.RawMessage) error {
	var op struct {
		ID        string          `json:"id"`
		Status    string          `json:"status"`
		Result    json.RawMessage `json:"result"`
		Integrity *bool           `json:"evidenceIntegrityValid"`
	}
	if json.Unmarshal(raw, &op) != nil || op.ID == "" || len(raw) > 524288 {
		return errors.New("invalid durable operation record")
	}
	if op.Status == "complete" && op.Integrity != nil && !*op.Integrity {
		return errors.New("evidence integrity check failed")
	}
	if len(op.Result) == 0 || string(op.Result) == "null" {
		op.Result = json.RawMessage(`{}`)
	}
	if err := s.persistWebsiteArtifacts(c, runID, raw); err != nil {
		return err
	}
	return s.db.Exec(`INSERT INTO hex_workspace_lab_executions
        (tenant_id,run_id,owner_user_id,operation_id,status,invocation,result,updated_at)
        VALUES (?,?,?,?,?,?,?,CURRENT_TIMESTAMP)
        ON CONFLICT(tenant_id,run_id,owner_user_id,operation_id) DO UPDATE SET
        status=CASE WHEN (hex_workspace_lab_executions.status IN ('complete','failed','blocked','cancelled','needs_review','interrupted') AND excluded.status IN ('proposed','approved','running') OR hex_workspace_lab_executions.status='interrupted' AND excluded.status='needs_review') THEN hex_workspace_lab_executions.status ELSE excluded.status END,invocation=CASE WHEN (hex_workspace_lab_executions.status IN ('complete','failed','blocked','cancelled','needs_review','interrupted') AND excluded.status IN ('proposed','approved','running') OR hex_workspace_lab_executions.status='interrupted' AND excluded.status='needs_review') THEN hex_workspace_lab_executions.invocation ELSE excluded.invocation END,
        result=CASE WHEN excluded.result='{}' OR (hex_workspace_lab_executions.status IN ('complete','failed','blocked','cancelled','needs_review','interrupted') AND excluded.status IN ('proposed','approved','running') OR hex_workspace_lab_executions.status='interrupted' AND excluded.status='needs_review') THEN hex_workspace_lab_executions.result ELSE excluded.result END,
        updated_at=CURRENT_TIMESTAMP`, s.tenantID, runID, c.GetUint64("uid"), op.ID, op.Status, string(raw), string(op.Result)).Error
}

func (s *HexWorkspaceService) syncLabOperation(c *gin.Context, who map[string]any, runID, operationID string) error {
	raw, err := tools.CallKaliLab(c.Request.Context(), "lab_result", map[string]any{"identity": who, "operationId": operationID}, "")
	if err != nil {
		return err
	}
	return s.persistLabOperation(c, runID, raw)
}

func (s *HexWorkspaceService) reconcileLabLedger(c *gin.Context) error {
	var rows []struct {
		RunID       string
		OperationID string
	}
	if err := s.db.Raw(`SELECT run_id,operation_id FROM hex_workspace_lab_executions WHERE tenant_id=? AND owner_user_id=? AND status='running' ORDER BY updated_at LIMIT 2`, s.tenantID, c.GetUint64("uid")).Scan(&rows).Error; err != nil {
		return err
	}
	for _, row := range rows {
		who := map[string]any{"tenant": s.tenantID, "runId": row.RunID, "ownerId": c.GetUint64("uid")}
		if err := s.syncLabOperation(c, who, row.RunID, row.OperationID); err != nil {
			return err
		}
	}
	return nil
}
