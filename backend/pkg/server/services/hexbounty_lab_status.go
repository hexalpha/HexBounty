package services

import (
	"context"
	"encoding/json"
	"github.com/gin-gonic/gin"
	"net/http"
	"hexbounty/pkg/server/response"
	"hexbounty/pkg/tools"
	"time"
)

func (s *HexWorkspaceService) AssessmentStatus(c *gin.Context) {
	if err := s.reconcileLabLedger(c); err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	var counts struct {
		Queued      int `json:"queued"`
		Running     int `json:"running"`
		Completed   int `json:"completed"`
		NeedsReview int `json:"needsReview"`
	}
	err := s.db.Raw(`SELECT COALESCE(SUM(CASE WHEN status IN ('proposed','approved') THEN 1 ELSE 0 END),0) AS queued,
        COALESCE(SUM(CASE WHEN status='running' THEN 1 ELSE 0 END),0) AS running,
        COALESCE(SUM(CASE WHEN status='complete' THEN 1 ELSE 0 END),0) AS completed,
        COALESCE(SUM(CASE WHEN status='needs_review' THEN 1 ELSE 0 END),0) AS needs_review
        FROM hex_workspace_lab_executions WHERE tenant_id=? AND owner_user_id=?`, s.tenantID, c.GetUint64("uid")).Scan(&counts).Error
	if err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	raw, hostErr := tools.CallKaliLab(ctx, "lab_status", map[string]any{"identity": map[string]any{"tenant": s.tenantID, "runId": "inventory", "ownerId": c.GetUint64("uid")}}, "")
	var host struct {
		Resources map[string]any `json:"resources"`
	}
	if hostErr == nil {
		_ = json.Unmarshal(raw, &host)
	}
	response.Success(c, http.StatusOK, gin.H{"resources": host.Resources, "database": "connected", "authenticatedTLSMCP": hostErr == nil, "hostAgent": hostErr == nil, "queue": counts, "modelHealth": "Inference is verified per persisted plan, not inferred from configuration.", "observedAt": time.Now().UTC()})
}
