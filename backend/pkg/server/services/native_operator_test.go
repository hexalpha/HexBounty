package services

import (
	"crypto/tls"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"net/http/httptest"
	"testing"
)

func TestNativeOperatorRequiresHTTPSOriginAndPinnedProxy(t *testing.T) {
	t.Setenv("HEXB_DEV_CANDIDATE", "true")
	t.Setenv("HEXB_DEV_AUTO_LOGIN_PROXY_IP", "10.247.48.6")
	t.Setenv("HEXB_DEV_AUTO_LOGIN_ORIGINS", "http://127.0.0.1:8548,https://127.0.0.1:8547")
	for _, x := range []struct {
		origin, peer, proto string
		tls                 bool
		allowed             bool
	}{{"https://127.0.0.1:8547", "10.247.48.6:1234", "https", false, true}, {"http://127.0.0.1:8548", "10.247.48.6:1234", "http", false, false}, {"https://evil.invalid", "10.247.48.6:1234", "https", false, false}, {"https://127.0.0.1:8547", "10.247.48.7:1234", "https", false, false}, {"https://127.0.0.1:8547", "127.0.0.1:1234", "", true, true}} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest("POST", "/", nil)
		c.Request.RemoteAddr = x.peer
		c.Request.Header.Set("Origin", x.origin)
		c.Request.Header.Set("X-Forwarded-Proto", x.proto)
		if x.tls {
			c.Request.TLS = &tls.ConnectionState{}
		}
		require.Equal(t, x.allowed, protectedOperatorHTTPS(c), x)
	}
}

func TestNativeTerminalMetadataReportNeverPersistsTranscriptOrInput(t *testing.T) {
	db := setupHexWorkspaceReportDB(t)
	seedHexWorkspaceReportRun(t, db, "tenant-a", "native-run", 1)
	s := NewHexWorkspaceService(db, "tenant-a")
	c, w := newHexWorkspaceReportContext("POST", "/", 1, []string{"hex.reports.create", "hex.reports.view"}, "")
	s.createNativeTerminalMetadataReport(c, "native-run", "example.test", []byte(`{"session":{"id":"owned-native","role":"human-operator","executionUid":1000,"status":"complete","exitCode":0,"shell":"/usr/bin/bash","bytes":37},"output":"PRIVATE_TRANSCRIPT_SENTINEL","data":"PRIVATE_STDIN_SENTINEL","inputHash":"PRIVATE_INPUT_HASH_SENTINEL"}`))
	require.Equal(t, 201, w.Code, w.Body.String())
	var reports, executions []struct{ Body string }
	require.NoError(t, db.Raw(`SELECT reproduction_summary||evidence||impact AS body FROM hex_workspace_reports`).Scan(&reports).Error)
	require.NoError(t, db.Raw(`SELECT result AS body FROM hex_workspace_lab_executions`).Scan(&executions).Error)
	require.Len(t, reports, 1)
	require.Len(t, executions, 1)
	for _, row := range append(reports, executions...) {
		require.NotContains(t, row.Body, "PRIVATE_")
	}
}
