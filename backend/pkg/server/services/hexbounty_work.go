package services

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gin-gonic/gin"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"hexbounty/pkg/server/response"
	"regexp"
	"strings"
	"sync"
	"time"
)

type hexWorkSettings struct {
	TargetType  string `json:"targetType"`
	Intensity   string `json:"intensity"`
	Objective   string `json:"objective"`
	IsolatedLab bool   `json:"isolatedLab"`
}

func validateWorkSettings(w *hexWorkSettings, target string) error {
	if w == nil {
		return nil
	}
	valid := map[string]bool{"AUTHORIZED_WEBSITE": true, "OWNED_APPLICATION": true, "LAB": true, "CTF": true, "BUG_BOUNTY": true, "EXISTING": true}
	if !valid[w.TargetType] || len(w.Objective) > 2000 || strings.TrimSpace(w.Objective) == "" {
		return errors.New("target type and bounded objective required")
	}
	if w.Intensity != "NORMAL" && w.Intensity != "HIGH" && w.Intensity != "AGGRESSIVE" {
		return errors.New("unsupported testing intensity")
	}
	if w.Intensity == "AGGRESSIVE" {
		ip := net.ParseIP(target)
		if !w.IsolatedLab || ip == nil || !ip.IsLoopback() || (w.TargetType != "LAB" && w.TargetType != "CTF") {
			return errors.New("aggressive checks require an explicitly confirmed isolated loopback lab or operator CTF")
		}
	}
	return nil
}
func (s *HexWorkspaceService) workSettings(c *gin.Context) (hexWorkSettings, bool) {
	run, ok := s.findRun(c)
	if !ok {
		return hexWorkSettings{}, false
	}
	var w hexWorkSettings
	if err := s.db.Raw(`SELECT target_type,intensity,objective,isolated_lab FROM hex_work_settings WHERE tenant_id=? AND run_id=? AND user_id=?`, s.tenantID, run.ID, c.GetUint64("uid")).Scan(&w).Error; err != nil {
		response.Error(c, response.ErrInternal, err)
		return w, false
	}
	if w.Intensity == "" {
		w = hexWorkSettings{TargetType: "EXISTING", Intensity: "NORMAL", Objective: run.Notes}
	}
	return w, true
}
func (s *HexWorkspaceService) GetWorkSettings(c *gin.Context) {
	w, ok := s.workSettings(c)
	if ok {
		response.Success(c, 200, w)
	}
}
func (s *HexWorkspaceService) RegisterWorkScope(c *gin.Context) {
	w, ok := s.workSettings(c)
	if !ok {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, 131073))
	if err != nil || len(raw) > 131072 {
		c.JSON(400, gin.H{"error": "Scope request exceeds limit"})
		return
	}
	var req struct {
		Methods   []string              `json:"methods"`
		TargetIP  string                `json:"targetIp"`
		WebConfig *WebsiteConfiguration `json:"webConfig"`
	}
	if json.Unmarshal(raw, &req) != nil {
		c.JSON(400, gin.H{"error": "Invalid scope request"})
		return
	}
	normal := map[string]bool{"lab_zap": true, "lab_web": true, "lab_browser": true, "lab_curl": true, "lab_openssl": true, "lab_dig": true, "lab_cli": true}
	for _, method := range req.Methods {
		if w.Intensity == "NORMAL" && !normal[method] {
			c.JSON(400, gin.H{"error": "Normal intensity supports passive HTTP, DNS, TLS, browser inspection and protected metadata profiles"})
			return
		}
		if method == "lab_train" && w.Intensity != "AGGRESSIVE" {
			c.JSON(400, gin.H{"error": "Lab verification requires aggressive intensity and isolated-lab confirmation"})
			return
		}
	}
	if w.Intensity == "AGGRESSIVE" {
		if err := validateWorkSettings(&w, req.TargetIP); err != nil {
			c.JSON(400, gin.H{"error": err.Error()})
			return
		}
	}
	if req.WebConfig != nil {
		maximum, pages := 12, 2
		if w.Intensity == "HIGH" {
			maximum, pages = 30, 5
		}
		if w.Intensity == "AGGRESSIVE" {
			maximum, pages = 40, 5
		}
		if req.WebConfig.MaxRequests > maximum || req.WebConfig.MaxPages > pages {
			c.JSON(400, gin.H{"error": "Request/page budget exceeds selected intensity"})
			return
		}
	}
	c.Request.Body = io.NopCloser(bytes.NewReader(raw))
	s.RegisterLab(c)
}

var researchGate struct {
	sync.Mutex
	last time.Time
}
var cveIDPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,8}$`)

func (s *HexWorkspaceService) ResearchCVE(c *gin.Context) {
	run, ok := s.findRun(c)
	if !ok {
		return
	}
	var req struct {
		Query  string `json:"query"`
		Source string `json:"source"`
	}
	if c.ShouldBindJSON(&req) != nil || len(req.Query) > 100 || len(strings.TrimSpace(req.Query)) < 3 {
		c.JSON(400, gin.H{"error": "Use a CVE ID or product/version query of 3–100 characters"})
		return
	}
	if req.Source == "" {
		req.Source = "nvd"
	}
	if req.Source != "nvd" && req.Source != "kev" {
		c.JSON(400, gin.H{"error": "Select NVD or CISA KEV"})
		return
	}
	if req.Source == "kev" && !cveIDPattern.MatchString(strings.ToUpper(req.Query)) {
		c.JSON(400, gin.H{"error": "CISA KEV lookup requires an exact CVE ID"})
		return
	}
	fallback := func(message string) bool { return s.cachedWorkResearch(c, run.ID, req.Query, req.Source, message) }
	if os.Getenv("HEXB_RESEARCH_ENABLED") != "true" {
		if !fallback("Live public advisory research is disabled; returning a verified prior cache entry") {
			c.JSON(503, gin.H{"error": "Public advisory research is disabled and no verified cache entry is available"})
		}
		return
	}
	researchGate.Lock()
	if time.Since(researchGate.last) < 7*time.Second {
		researchGate.Unlock()
		c.JSON(429, gin.H{"error": "Research rate limit; retry after seven seconds"})
		return
	}
	researchGate.last = time.Now()
	researchGate.Unlock()
	params := url.Values{"resultsPerPage": {"5"}}
	if cveIDPattern.MatchString(strings.ToUpper(req.Query)) {
		params.Set("cveId", strings.ToUpper(req.Query))
	} else {
		params.Set("keywordSearch", req.Query)
	}
	source := "https://services.nvd.nist.gov/rest/json/cves/2.0?" + params.Encode()
	if req.Source == "kev" {
		source = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	}
	request, err := http.NewRequestWithContext(c.Request.Context(), "GET", source, nil)
	if err != nil {
		c.JSON(400, gin.H{"error": "Invalid research query"})
		return
	}
	client := http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	reply, err := client.Do(request)
	if err != nil {
		if fallback("Live advisory source unavailable; returning verified cached reference data") {
			return
		}
		c.JSON(502, gin.H{"error": "Public advisory source is unavailable and no verified cache entry exists"})
		return
	}
	defer reply.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(reply.Body, 4*1024*1024+1))
	if err != nil || len(raw) > 4*1024*1024 || reply.StatusCode != 200 {
		if fallback("Live advisory response unavailable; returning verified cached reference data") {
			return
		}
		c.JSON(502, gin.H{"error": "Advisory response unavailable or exceeds budget"})
		return
	}
	var data map[string]any
	if json.Unmarshal(raw, &data) != nil {
		c.JSON(502, gin.H{"error": "Invalid NVD response"})
		return
	}
	if req.Source == "kev" {
		entries := []any{}
		if vulnerabilities, ok := data["vulnerabilities"].([]any); ok {
			for _, value := range vulnerabilities {
				if row, ok := value.(map[string]any); ok && row["cveID"] == strings.ToUpper(req.Query) {
					entries = append(entries, map[string]any{"cve": map[string]any{"id": row["cveID"], "descriptions": []map[string]any{{"lang": "en", "value": row["shortDescription"]}}, "references": []map[string]any{{"url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}}, "kev": row}})
					if len(entries) >= 5 {
						break
					}
				}
			}
		}
		data = map[string]any{"vulnerabilities": entries, "catalogVersion": data["catalogVersion"], "dateReleased": data["dateReleased"]}
	}
	// Advisory configurations are reference data, never a verified target finding.
	result := gin.H{"source": source, "retrievedAt": time.Now().UTC(), "query": req.Query, "applicability": "Unverified: compare affected version ranges and preconditions with observed evidence before any conclusion.", "vulnerabilityAsserted": false, "data": data}
	body, _ := json.Marshal(result)
	sum := sha256.Sum256(body)
	id, _ := newHexWorkspaceID()
	if err := s.db.Exec(`INSERT INTO hex_work_research(id,tenant_id,user_id,run_id,query,data,sha256)VALUES(?,?,?,?,?,?,?)`, id, s.tenantID, c.GetUint64("uid"), run.ID, req.Query, string(body), hex.EncodeToString(sum[:])).Error; err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	response.Success(c, 200, gin.H{"id": id, "sha256": hex.EncodeToString(sum[:]), "research": result})
}
func (s *HexWorkspaceService) ListResearch(c *gin.Context) {
	run, ok := s.findRun(c)
	if !ok {
		return
	}
	rows := []struct {
		ID     string      `json:"id"`
		Data   hexChatJSON `json:"research"`
		SHA256 string      `gorm:"column:sha256" json:"sha256"`
	}{}
	if err := s.db.Raw(`SELECT id,data,sha256 FROM hex_work_research WHERE tenant_id=? AND user_id=? AND run_id=? ORDER BY created_at DESC LIMIT 50`, s.tenantID, c.GetUint64("uid"), run.ID).Scan(&rows).Error; err != nil {
		response.Error(c, response.ErrInternal, err)
		return
	}
	response.Success(c, 200, gin.H{"items": rows})
}

// Advisory notes remain unverified references, separate from target findings.
// Legacy test/development schemas without the additive table have no notes.
func (s *HexWorkspaceService) researchReportReferences(uid uint64, runID string) ([]string, error) {
	references := []string{}
	if !s.db.HasTable("hex_work_research") {
		return references, nil
	}
	rows := []struct {
		ID     string
		Data   hexChatJSON
		SHA256 string `gorm:"column:sha256"`
	}{}
	if err := s.db.Raw(`SELECT id,data,sha256 FROM hex_work_research WHERE tenant_id=? AND user_id=? AND run_id=? ORDER BY created_at DESC,id LIMIT 5`, s.tenantID, uid, runID).Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, row := range rows {
		var note struct {
			Source string `json:"source"`
			Query  string `json:"query"`
		}
		if err := json.Unmarshal(row.Data, &note); err != nil {
			return nil, err
		}
		references = append(references, fmt.Sprintf("Unverified public advisory research; no target vulnerability asserted. %s | query: %s | research receipt: %s sha256:%s", note.Source, note.Query, row.ID, row.SHA256))
	}
	return references, nil
}

// A cache receipt is owner/tenant-bound and its stored body must match the
// recorded hash. Cached advisories never imply a verified target vulnerability.
func (s *HexWorkspaceService) cachedWorkResearch(c *gin.Context, runID, query, kind, diagnostic string) bool {
	if !s.db.HasTable("hex_work_research") {
		return false
	}
	rows := []struct {
		ID     string
		Data   hexChatJSON
		SHA256 string `gorm:"column:sha256"`
	}{}
	if s.db.Raw(`SELECT id,data,sha256 FROM hex_work_research WHERE tenant_id=? AND user_id=? AND query=? ORDER BY created_at DESC LIMIT 8`, s.tenantID, c.GetUint64("uid"), query).Scan(&rows).Error != nil {
		return false
	}
	for _, row := range rows {
		var decoded any
		decoder := json.NewDecoder(bytes.NewReader(row.Data))
		decoder.UseNumber()
		if decoder.Decode(&decoded) != nil {
			continue
		}
		canonical, _ := json.Marshal(decoded)
		hash := sha256.Sum256(canonical)
		if hex.EncodeToString(hash[:]) != row.SHA256 {
			continue
		}
		var value map[string]any
		if json.Unmarshal(row.Data, &value) != nil {
			continue
		}
		source, _ := value["source"].(string)
		valid := kind == "nvd" && strings.HasPrefix(source, "https://services.nvd.nist.gov/rest/json/cves/2.0?") || kind == "kev" && source == "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
		if !valid {
			continue
		}
		value["offlineCache"] = true
		value["cachedFromReceipt"] = row.ID
		value["vulnerabilityAsserted"] = false
		body, _ := json.Marshal(value)
		sum := sha256.Sum256(body)
		checksum := hex.EncodeToString(sum[:])
		id, _ := newHexWorkspaceID()
		if s.db.Exec(`INSERT INTO hex_work_research(id,tenant_id,user_id,run_id,query,data,sha256)VALUES(?,?,?,?,?,?,?)`, id, s.tenantID, c.GetUint64("uid"), runID, query, string(body), checksum).Error != nil {
			return false
		}
		response.Success(c, 200, gin.H{"id": id, "sha256": checksum, "research": value, "offlineCache": true, "diagnostic": diagnostic, "vulnerabilityAsserted": false})
		return true
	}
	return false
}
