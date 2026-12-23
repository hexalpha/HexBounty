package services

import (
	"bytes"
	"github.com/stretchr/testify/require"
	"net/http/httptest"
	"testing"
)

func TestOperatorTerminalCannotSupplyBackendIdentityOrGeneratedAction(t *testing.T) {
	db := setupWorkflowCreateDB(t)
	defer db.Close()
	svc := NewHexWorkspaceService(db, "tenant-a")
	for _, body := range []string{`{"action":"create","identity":{"ownerId":2}}`, `{"action":"model_shell","data":"id"}`} {
		c, w := newHexWorkspaceDeleteContext("POST", "run-1", 1, nil)
		c.Request = httptest.NewRequest("POST", "/", bytes.NewBufferString(body))
		c.Request.Header.Set("Content-Type", "application/json")
		svc.OperatorTerminal(c)
		require.Equal(t, 400, w.Code)
	}
}
