package services

import (
	"fmt"
	"github.com/gin-gonic/gin"
	"net/http"
	"hexbounty/pkg/server/response"
	"hexbounty/pkg/tools"
	"strings"
)

// Propose selects a tool only. Scope, arguments and approvals stay deterministic.
func (s *HexWorkspaceService) Propose(c *gin.Context) {
	var req struct {
		Intent string `json:"intent" binding:"required,max=500"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	run, ok := s.findRun(c)
	if !ok {
		return
	}
	if !run.AuthorizationConfirmed {
		response.Error(c, response.ErrHexWorkspaceScopeRejected, fmt.Errorf("authorization confirmation is missing"))
		return
	}
	// Reject invalid stored scope before spending an inference call.
	if _, _, err := tools.BuildAssessmentCommand(tools.AssessmentTaskProposal{Tool: "dig", Target: run.Target}, run.AllowedAssets, run.ExcludedAssets); err != nil {
		response.Error(c, response.ErrHexWorkspaceScopeRejected, err)
		return
	}
	modelURL, err := tools.AssessmentModelBaseURL()
	if err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	proposal, err := tools.ProposeAssessment(c.Request.Context(), http.DefaultClient, modelURL, req.Intent, run.Target)
	if err != nil {
		response.Error(c, response.ErrHexWorkspaceInvalidRequest, err)
		return
	}
	argv, _, err := tools.BuildAssessmentCommand(proposal, run.AllowedAssets, run.ExcludedAssets)
	if err != nil {
		response.Error(c, response.ErrHexWorkspaceScopeRejected, err)
		return
	}
	result := gin.H{"proposal": proposal, "commandPreview": strings.Join(argv, " "), "requiresApproval": true}
	s.recordEvent(c.GetUint64("uid"), run.ID, HexWorkspaceEvent{EventType: "audit", Phase: "approval", Severity: "INFO", Message: "Local model proposed one tool; operator approval required.", Payload: mustJSON(result)})
	response.Success(c, http.StatusOK, result)
}
