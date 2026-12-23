package services

import (
	"encoding/json"
	"errors"
	"github.com/gin-gonic/gin"
	"github.com/jinzhu/gorm"
)

// Status reads can re-import durable findings. Identical content must preserve
// the original history timestamp, including across application restarts.
const labFindingChangedSQL = ` WHERE hex_workspace_lab_findings.disposition IS DISTINCT FROM excluded.disposition
 OR hex_workspace_lab_findings.severity IS DISTINCT FROM excluded.severity
 OR hex_workspace_lab_findings.confidence IS DISTINCT FROM excluded.confidence
 OR hex_workspace_lab_findings.body IS DISTINCT FROM excluded.body`

func (s *HexWorkspaceService) persistLabFindings(c *gin.Context, runID string, raw json.RawMessage) error {
	var website struct {
		Web json.RawMessage `json:"web"`
	}
	_ = json.Unmarshal(raw, &website)
	if len(website.Web) > 0 && string(website.Web) != "null" {
		return s.persistWebsiteFindings(c, runID, website.Web)
	}
	var state struct {
		Analysis struct {
			Findings []json.RawMessage `json:"findings"`
		} `json:"analysis"`
	}
	if json.Unmarshal(raw, &state) != nil || len(state.Analysis.Findings) > 1024 {
		return errors.New("invalid finding analysis")
	}
	return s.db.Transaction(func(tx *gorm.DB) error {
		for _, body := range state.Analysis.Findings {
			var item struct {
				ID          string `json:"id"`
				Disposition string `json:"disposition"`
				Severity    string `json:"severity"`
				Confidence  string `json:"confidence"`
			}
			if json.Unmarshal(body, &item) != nil || len(item.ID) != 72 || len(body) > 32768 {
				return errors.New("invalid correlated finding")
			}
			if err := tx.Exec(`INSERT INTO hex_workspace_lab_findings(tenant_id,run_id,owner_user_id,finding_id,disposition,severity,confidence,body,updated_at)
                VALUES(?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)
                ON CONFLICT(tenant_id,run_id,owner_user_id,finding_id) DO UPDATE SET disposition=excluded.disposition,severity=excluded.severity,confidence=excluded.confidence,body=excluded.body,updated_at=CURRENT_TIMESTAMP`+labFindingChangedSQL,
				s.tenantID, runID, c.GetUint64("uid"), item.ID, item.Disposition, item.Severity, item.Confidence, string(body)).Error; err != nil {
				return err
			}
		}
		return nil
	})
}
