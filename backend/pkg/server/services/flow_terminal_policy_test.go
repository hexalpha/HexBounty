package services

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"hexbounty/pkg/config"
)

func TestFlowTerminalPolicyMetadataRequiresFlowAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name       string
		uid        int64
		privileges []string
		status     int
	}{
		{"owner", 42, []string{"flows.view"}, 200},
		{"administrator", 7, []string{"flows.admin"}, 200},
		{"other owner", 7, []string{"flows.view"}, 404},
		{"unauthenticated", 0, nil, 403},
		{"no flow privilege", 42, nil, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := setupFlowFileServiceTestDB(t)
			require.NoError(t, db.Exec(`INSERT INTO flows (id, user_id, model, model_provider_name, model_provider_type, tool_call_id_template) VALUES (1,42,'local','custom','custom','tcid')`).Error)
			c, w := newFlowFileTestContext(http.MethodGet, "/flows/1", nil, tc.privileges, uint64(tc.uid), 1)
			NewFlowService(db, nil, nil, nil, nil, &config.Config{TerminalBackend: "host-ssh", HostTerminalCommandPolicy: "unrestricted"}).GetFlow(c)
			require.Equal(t, tc.status, w.Code)
			var resp struct {
				Data struct {
					Policy string `json:"terminal_command_policy"`
				} `json:"data"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			if tc.status == 200 {
				require.Equal(t, "unrestricted", resp.Data.Policy)
			} else {
				require.Empty(t, resp.Data.Policy)
			}
		})
	}
}
