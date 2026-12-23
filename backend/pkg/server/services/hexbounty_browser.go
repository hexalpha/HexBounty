package services

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/gin-gonic/gin"
	"io"
	"net/url"
	"regexp"
	"strings"
)

type websiteBrowserAction struct {
	ID           string `json:"id"`
	Type         string `json:"type"`
	Selector     string `json:"selector,omitempty"`
	Value        string `json:"value,omitempty"`
	URL          string `json:"url,omitempty"`
	Milliseconds *int   `json:"milliseconds,omitempty"`
}
type websiteBrowserPolicy struct {
	Enabled      bool                   `json:"enabled"`
	AIActions    bool                   `json:"aiActions"`
	MaxActions   int                    `json:"maxActions"`
	Actions      []websiteBrowserAction `json:"actions"`
	PostRequests []struct {
		Path   string            `json:"path"`
		Fields map[string]string `json:"fields"`
	} `json:"postRequests,omitempty"`
}

func validateWebsiteBrowser(w *WebsiteConfiguration) error {
	if len(w.Browser) == 0 {
		return nil
	}
	if len(w.Browser) > 8192 {
		return errors.New("browser policy exceeds budget")
	}
	var policy websiteBrowserPolicy
	dec := json.NewDecoder(bytes.NewReader(w.Browser))
	dec.DisallowUnknownFields()
	if dec.Decode(&policy) != nil || dec.Decode(new(any)) != io.EOF || !policy.Enabled || policy.MaxActions < 1 || policy.MaxActions > 8 || len(policy.Actions) > 8 || len(policy.PostRequests) > 4 {
		return errors.New("invalid bounded browser policy")
	}
	base, _ := url.Parse(w.URL)
	validURL := func(value string) bool {
		p, e := url.Parse(value)
		if e != nil || p.User != nil || p.Scheme != base.Scheme || p.Host != base.Host || len(p.Fragment) > 120 {
			return false
		}
		for _, prefix := range w.PathPrefixes {
			if strings.HasPrefix(p.Path, prefix) {
				return true
			}
		}
		return false
	}
	ids := map[string]bool{}
	id := regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	selector := regexp.MustCompile(`^#[A-Za-z][A-Za-z0-9_-]{0,79}$`)
	for _, a := range policy.Actions {
		if !id.MatchString(a.ID) || ids[a.ID] {
			return errors.New("unique typed browser action IDs required")
		}
		ids[a.ID] = true
		switch a.Type {
		case "navigate", "tab", "post":
			if !validURL(a.URL) {
				return errors.New("browser navigation outside approved origin/paths")
			}
		case "click", "fill", "press":
			if !selector.MatchString(a.Selector) {
				return errors.New("exact browser element ID required")
			}
			if a.Type == "fill" && (len(a.Value) < 1 || len(a.Value) > 120) {
				return errors.New("bounded approved test value required")
			}
			if a.Type == "press" && a.Value != "Enter" && a.Value != "Tab" && a.Value != "Escape" {
				return errors.New("unsupported browser key")
			}
		case "wait":
			if a.Milliseconds == nil || *a.Milliseconds < 0 || *a.Milliseconds > 1000 {
				return errors.New("bounded browser wait required")
			}
		case "snapshot":
		default:
			return errors.New("unsupported typed browser action")
		}
	}
	return nil // Host repeats full path, method, value and request validation before dispatch.
}

func (s *HexWorkspaceService) persistBrowserPreviews(c *gin.Context, runID string, raw json.RawMessage) error {
	var state struct {
		Web struct {
			Artifacts []struct {
				ID          string `json:"id"`
				SHA         string `json:"sha256"`
				OperationID string `json:"operationId"`
			} `json:"artifacts"`
		} `json:"web"`
	}
	if json.Unmarshal(raw, &state) != nil {
		return errors.New("invalid browser preview state")
	}
	if len(state.Web.Artifacts) > 128 {
		return errors.New("browser preview budget exceeded")
	}
	for _, a := range state.Web.Artifacts {
		if a.OperationID == "" {
			continue
		}
		op, _ := json.Marshal(map[string]any{"id": a.OperationID, "result": map[string]any{"web": map[string]any{"artifacts": []map[string]string{{"id": a.ID, "sha256": a.SHA}}}}})
		if err := s.persistWebsiteArtifacts(c, runID, op); err != nil {
			return err
		}
	}
	return nil
}
