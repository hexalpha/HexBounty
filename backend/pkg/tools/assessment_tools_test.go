package tools

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBuildAssessmentCommand_UsesTypedArgumentsAndScope(t *testing.T) {
	command, spec, err := BuildAssessmentCommand(
		AssessmentTaskProposal{Tool: "curl", Target: "api.example.test", Path: "/robots.txt"},
		[]string{"*.example.test"},
		nil,
	)
	require.NoError(t, err)
	require.Equal(t, "curl", spec.Name)
	require.Equal(t, []string{
		"curl", "--cacert", AssessmentTLSCAFile, "--fail", "--silent", "--show-error", "--head", "--max-time", "10",
		"https://api.example.test/robots.txt",
	}, command)
}

func TestBuildAssessmentCommandPreview_FingerprintsNormalizedArgumentsAndContext(t *testing.T) {
	proposal := AssessmentTaskProposal{
		Tool: "curl", Target: "api.example.test", Ports: []int{8443}, Path: "/health",
	}
	preview, err := BuildAssessmentCommandPreview(proposal, []string{"api.example.test"}, nil)
	require.NoError(t, err)
	require.Equal(t, "curl --cacert "+AssessmentTLSCAFile+" --fail --silent --show-error --head --max-time 10 https://api.example.test:8443/health", preview.Command)
	require.Equal(t, AssessmentTLSCAFile, preview.Arguments[2])
	require.Equal(t, "application-container", preview.ExecutionLocation)
	require.Equal(t, "api.example.test", preview.Target)
	require.Len(t, preview.Fingerprint, 64)

	samePreview, err := BuildAssessmentCommandPreview(proposal, []string{"api.example.test"}, nil)
	require.NoError(t, err)
	require.Equal(t, preview.Fingerprint, samePreview.Fingerprint)

	changedPreview, err := BuildAssessmentCommandPreview(
		AssessmentTaskProposal{Tool: "curl", Target: proposal.Target, Ports: []int{9443}, Path: proposal.Path},
		[]string{"api.example.test"}, nil,
	)
	require.NoError(t, err)
	require.NotEqual(t, preview.Fingerprint, changedPreview.Fingerprint)
}

func TestExecuteAssessment_RunsTypedBinaryAndCapturesResult(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	result := ExecuteAssessment(ctx, []string{"whoami"})

	require.Equal(t, 0, result.ExitCode)
	require.NotEmpty(t, strings.TrimSpace(result.Stdout))
	require.Empty(t, result.Stderr)
	require.GreaterOrEqual(t, result.Duration, time.Duration(0))
}

func TestBuildAssessmentCommand_RejectsShellInputAndOutOfScopeTargets(t *testing.T) {
	_, _, err := BuildAssessmentCommand(
		AssessmentTaskProposal{Tool: "curl", Target: "example.test; whoami"},
		[]string{"example.test"},
		nil,
	)
	require.Error(t, err)

	_, _, err = BuildAssessmentCommand(
		AssessmentTaskProposal{Tool: "dig", Target: "outside.test"},
		[]string{"example.test"},
		nil,
	)
	require.Error(t, err)
}

func TestBuildAssessmentCommand_RequiresApprovalForUnsupportedActiveTools(t *testing.T) {
	for _, tool := range []string{"nuclei", "httpx", "whatweb", "subfinder"} {
		command, spec, err := BuildAssessmentCommand(
			AssessmentTaskProposal{Tool: tool, Target: "example.test"},
			[]string{"example.test"},
			nil,
		)
		require.NoError(t, err, tool)
		if tool != "subfinder" {
			require.True(t, spec.RequiresApproval, tool)
		}
		require.Equal(t, tool, command[0])
	}
}

func TestBuildAssessmentCommand_BuildsLocalHTTPxURL(t *testing.T) {
	command, _, err := BuildAssessmentCommand(
		AssessmentTaskProposal{Tool: "httpx", Target: "127.0.0.1", Ports: []int{18080}, Scheme: "http"},
		[]string{"127.0.0.1"},
		nil,
	)

	require.NoError(t, err)
	require.Equal(t, "http://127.0.0.1:18080/", command[2])
	require.Contains(t, command, "-rt")
}

func TestBuildAssessmentCommand_DefaultsWebToolsToHTTPS(t *testing.T) {
	command, _, err := BuildAssessmentCommand(
		AssessmentTaskProposal{Tool: "whatweb", Target: "example.test"},
		[]string{"example.test"},
		nil,
	)

	require.NoError(t, err)
	require.Equal(t, "https://example.test/", command[len(command)-1])
}

func TestParseAssessmentEvidence_ParsesJSONLines(t *testing.T) {
	evidence, err := ParseAssessmentEvidence("httpx", "localhost", "{\"url\":\"https://localhost/\",\"status-code\":200}\n")

	require.NoError(t, err)
	require.Len(t, evidence, 1)
	require.Equal(t, "httpx", evidence[0].Tool)
	require.Equal(t, float64(200), evidence[0].Data["status-code"])
}

func TestParseAssessmentEvidence_ParsesWhatWebArray(t *testing.T) {
	evidence, err := ParseAssessmentEvidence("whatweb", "localhost", `[{"Target":"https://localhost/","HTTPServer":"fixture"}]`)

	require.NoError(t, err)
	require.Len(t, evidence, 1)
	require.Equal(t, "fixture", evidence[0].Data["HTTPServer"])
}

func TestAssessmentToolInventory_ReturnsKnownToolsWithoutExecutingTargets(t *testing.T) {
	statuses := AssessmentToolInventory(context.Background())
	require.Len(t, statuses, len(assessmentToolSpecs))
	for _, status := range statuses {
		require.NotEmpty(t, status.Name)
		require.Contains(t, []string{"healthy", "degraded", "unavailable"}, status.Health)
		require.False(t, strings.Contains(status.Version, "\n"))
	}
}
