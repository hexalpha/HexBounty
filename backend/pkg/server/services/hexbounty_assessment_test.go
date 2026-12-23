package services

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRenderReportHTML_EscapesStoredContent(t *testing.T) {
	report := HexWorkspaceReport{
		Title:               `<img src=x onerror="alert(1)">`,
		Severity:            `<script>alert(1)</script>`,
		ReproductionSummary: `<svg onload="alert(1)">`,
		Evidence:            []string{`<iframe src="javascript:alert(1)"></iframe>`},
		Remediation:         `<script>alert(1)</script>`,
	}

	body, err := renderReportHTML(report)
	require.NoError(t, err)
	require.NotContains(t, body, `<img`)
	require.NotContains(t, body, `<script`)
	require.NotContains(t, body, `<svg`)
	require.NotContains(t, body, `<iframe`)
	require.Contains(t, body, `&lt;img`)
	require.Contains(t, body, `&lt;script`)
	require.Contains(t, body, `&lt;svg`)
	require.Contains(t, body, `&lt;iframe`)
}
