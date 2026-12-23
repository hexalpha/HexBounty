package tools

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type AssessmentToolSpec struct {
	Name             string
	Binary           string
	Purpose          string
	Group            string
	Location         string
	ReadOnly         bool
	RequiresApproval bool
	VersionArgs      []string
}

type AssessmentToolStatus struct {
	Name             string `json:"name"`
	Purpose          string `json:"purpose"`
	Group            string `json:"group"`
	Binary           string `json:"binary"`
	Location         string `json:"location"`
	ReadOnly         bool   `json:"readOnly"`
	RequiresApproval bool   `json:"requiresApproval"`
	Health           string `json:"health"`
	Version          string `json:"version,omitempty"`
}

type AssessmentTaskProposal struct {
	Action               string `json:"action,omitempty"`
	Tool                 string `json:"tool"`
	Target               string `json:"target"`
	Reason               string `json:"reason,omitempty"`
	Question             string `json:"question,omitempty"`
	Ports                []int  `json:"ports,omitempty"`
	Path                 string `json:"path,omitempty"`
	Scheme               string `json:"scheme,omitempty"`
	PromptTokens         int    `json:"promptTokens,omitempty"`
	OutputTokens         int    `json:"outputTokens,omitempty"`
	TotalTokens          int    `json:"totalTokens,omitempty"`
	CompletionTokenLimit int    `json:"-"`
	ModelContext         string `json:"-"`
	ModelResponse        string `json:"-"`
}

type AssessmentEvidence struct {
	Tool   string         `json:"tool"`
	Target string         `json:"target"`
	Data   map[string]any `json:"data"`
}

type AssessmentCommandPreview struct {
	Tool              string   `json:"tool"`
	Target            string   `json:"target"`
	Ports             []int    `json:"ports,omitempty"`
	Path              string   `json:"path,omitempty"`
	Scheme            string   `json:"scheme,omitempty"`
	Arguments         []string `json:"arguments"`
	Command           string   `json:"command"`
	ExecutionLocation string   `json:"executionLocation"`
	ReadOnly          bool     `json:"readOnly"`
	RequiresApproval  bool     `json:"requiresApproval"`
	Fingerprint       string   `json:"fingerprint"`
}

const AssessmentTLSCAFile = "/opt/hexbounty/ssl/service_ca.crt"

var assessmentToolSpecs = []AssessmentToolSpec{
	{Name: "kali_id", Binary: "@kali-mcp", Group: "system", Location: "kali-host", Purpose: "fixed local host kali_id", ReadOnly: true},
	{Name: "kali_whoami", Binary: "@kali-mcp", Group: "system", Location: "kali-host", Purpose: "fixed local host kali_whoami", ReadOnly: true},
	{Name: "kali_uname", Binary: "@kali-mcp", Group: "system", Location: "kali-host", Purpose: "fixed local host kali_uname", ReadOnly: true},
	{Name: "kali_id_version", Binary: "@kali-mcp", Group: "system", Location: "kali-host", Purpose: "fixed local host kali_id_version", ReadOnly: true},
	{Name: "kali_whoami_version", Binary: "@kali-mcp", Group: "system", Location: "kali-host", Purpose: "fixed local host kali_whoami_version", ReadOnly: true},
	{Name: "kali_uname_version", Binary: "@kali-mcp", Group: "system", Location: "kali-host", Purpose: "fixed local host kali_uname_version", ReadOnly: true},

	{Name: "whoami", Binary: "whoami", Group: "system", Location: "application-container", Purpose: "local account identity", ReadOnly: true, VersionArgs: []string{"--help"}},
	{Name: "uname", Binary: "uname", Group: "system", Location: "application-container", Purpose: "local system identity", ReadOnly: true, VersionArgs: []string{"-a"}},
	{Name: "nmap", Binary: "nmap", Group: "recon", Location: "application-container", Purpose: "service identification", ReadOnly: true, RequiresApproval: true, VersionArgs: []string{"--version"}},
	{Name: "dig", Binary: "dig", Group: "recon", Location: "application-container", Purpose: "DNS inspection", ReadOnly: true, VersionArgs: []string{"-v"}},
	{Name: "nslookup", Binary: "nslookup", Group: "recon", Location: "application-container", Purpose: "DNS inspection", ReadOnly: true, VersionArgs: []string{"-version"}},
	{Name: "curl", Binary: "curl", Group: "web", Location: "application-container", Purpose: "HTTP header inspection", ReadOnly: true, VersionArgs: []string{"--version"}},
	{Name: "nuclei", Binary: "nuclei", Group: "web", Location: "application-container", Purpose: "template-based health checks", ReadOnly: true, RequiresApproval: true, VersionArgs: []string{"-version"}},
	{Name: "httpx", Binary: "httpx", Group: "recon", Location: "application-container", Purpose: "HTTP service inspection", ReadOnly: true, RequiresApproval: true, VersionArgs: []string{"-version"}},
	{Name: "whatweb", Binary: "whatweb", Group: "recon", Location: "application-container", Purpose: "HTTP technology inspection", ReadOnly: true, RequiresApproval: true, VersionArgs: []string{"--version"}},
	{Name: "subfinder", Binary: "subfinder", Group: "recon", Location: "application-container", Purpose: "passive subdomain discovery", ReadOnly: true, VersionArgs: []string{"-version"}},
}

func NormalizeAssessmentToolAllowlist(names []string) ([]string, error) {
	if len(names) == 0 {
		for _, spec := range assessmentToolSpecs {
			if spec.ReadOnly && (spec.Location != "kali-host" || os.Getenv("HEXB_KALI_MCP_URL") != "") {
				names = append(names, spec.Name)
			}
		}
	}
	allowed := make(map[string]struct{}, len(names))
	result := make([]string, 0, len(names))
	for _, name := range names {
		spec, ok := assessmentSpec(name)
		if !ok || !spec.ReadOnly {
			return nil, fmt.Errorf("assessment tool %q is not an allowed read-only tool", name)
		}
		if _, exists := allowed[name]; exists {
			return nil, fmt.Errorf("assessment tool %q is listed more than once", name)
		}
		allowed[name] = struct{}{}
		result = append(result, name)
	}
	if len(result) == 0 {
		return nil, errors.New("at least one read-only assessment tool is required")
	}
	return result, nil
}

func AssessmentToolInventory(ctx context.Context) []AssessmentToolStatus {
	statuses := make([]AssessmentToolStatus, 0, len(assessmentToolSpecs))
	for _, spec := range assessmentToolSpecs {
		status := AssessmentToolStatus{
			Name: spec.Name, Purpose: spec.Purpose, Group: spec.Group, Binary: spec.Binary,
			Location: spec.Location, ReadOnly: spec.ReadOnly, RequiresApproval: spec.RequiresApproval,
			Health: "unavailable",
		}
		if spec.Location == "kali-host" {
			if _, err := newKaliClient(); err == nil {
				status.Health = "configured"
				status.Version = "TLS MCP adapter; execution verified per result"
			}
			statuses = append(statuses, status)
			continue
		}
		path, err := exec.LookPath(spec.Binary)
		if err == nil {
			versionCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			output, versionErr := exec.CommandContext(versionCtx, path, spec.VersionArgs...).CombinedOutput()
			cancel()
			if versionErr == nil && len(output) > 0 {
				status.Health = "healthy"
				status.Version = toolVersion(spec.Name, string(output))
			} else {
				status.Health = "degraded"
			}
		}
		statuses = append(statuses, status)
	}
	return statuses
}

type AssessmentExecutionResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Duration time.Duration
}

func ExecuteAssessment(ctx context.Context, command []string) AssessmentExecutionResult {
	if len(command) > 0 && command[0] == "@kali-mcp" {
		return executeKaliAssessment(ctx, command)
	}
	started := time.Now()
	result := AssessmentExecutionResult{ExitCode: -1}
	if len(command) == 0 {
		result.Stderr = "empty command"
		return result
	}
	var stdout, stderr strings.Builder
	process := exec.CommandContext(ctx, command[0], command[1:]...)
	process.Stdout = &stdout
	process.Stderr = &stderr
	err := process.Run()
	result.Stdout, result.Stderr = stdout.String(), stderr.String()
	if err == nil {
		result.ExitCode = 0
	} else {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			result.ExitCode = exitErr.ExitCode()
		}
		if result.Stderr == "" {
			result.Stderr = err.Error()
		}
	}
	result.Duration = time.Since(started).Round(time.Millisecond)
	return result
}

func BuildAssessmentCommand(proposal AssessmentTaskProposal, allowed, excluded []string) ([]string, AssessmentToolSpec, error) {
	spec, ok := assessmentSpec(proposal.Tool)
	if !ok {
		return nil, AssessmentToolSpec{}, fmt.Errorf("assessment tool %q is not permitted", proposal.Tool)
	}
	target, err := normalizeAssessmentTarget(proposal.Target)
	if err != nil {
		return nil, AssessmentToolSpec{}, err
	}
	if !assessmentScopeContains(target, allowed) || assessmentScopeContains(target, excluded) {
		return nil, AssessmentToolSpec{}, fmt.Errorf("assessment target %q is outside the authorized scope", proposal.Target)
	}

	if proposal.Tool != "nmap" && proposal.Tool != "curl" && proposal.Tool != "httpx" && proposal.Tool != "whatweb" && proposal.Tool != "nuclei" && len(proposal.Ports) > 0 || proposal.Tool != "curl" && proposal.Path != "" {
		return nil, AssessmentToolSpec{}, errors.New("arguments do not match tool")
	}
	if spec.Location == "kali-host" {
		if target != "localhost" || len(proposal.Ports) > 0 || proposal.Path != "" {
			return nil, AssessmentToolSpec{}, errors.New("host commands require an authorized localhost target and no arguments")
		}
		return []string{"@kali-mcp", spec.Name, "localhost"}, spec, nil
	}
	switch spec.Name {
	case "whoami", "uname":
		if target != "localhost" && target != "127.0.0.1" && target != "::1" {
			return nil, AssessmentToolSpec{}, errors.New("identity tools require a scoped localhost target")
		}
		return []string{spec.Binary}, spec, nil
	case "nmap":
		ports, err := assessmentPorts(proposal.Ports)
		if err != nil {
			return nil, AssessmentToolSpec{}, err
		}
		return []string{"nmap", "-Pn", "-T2", "--top-ports", strconv.Itoa(ports), target}, spec, nil
	case "dig", "nslookup":
		return []string{spec.Binary, target}, spec, nil
	case "curl":
		path := proposal.Path
		if path == "" {
			path = "/"
		}
		if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\r\n") {
			return nil, AssessmentToolSpec{}, errors.New("HTTP path must be a single absolute path")
		}
		port := ""
		if len(proposal.Ports) > 0 {
			if len(proposal.Ports) != 1 || proposal.Ports[0] < 1 || proposal.Ports[0] > 65535 {
				return nil, AssessmentToolSpec{}, errors.New("HTTP port must be between 1 and 65535")
			}
			port = ":" + strconv.Itoa(proposal.Ports[0])
		}
		return []string{"curl", "--cacert", AssessmentTLSCAFile, "--fail", "--silent", "--show-error", "--head", "--max-time", "10", "https://" + assessmentURLHost(target) + port + path}, spec, nil
	case "nuclei":
		url, err := assessmentWebURL(target, proposal.Scheme, proposal.Ports)
		if err != nil {
			return nil, AssessmentToolSpec{}, err
		}
		return []string{"nuclei", "-u", url, "-t", "/opt/hexbounty/nuclei-templates/hexbounty-health.yaml", "-jsonl", "-silent", "-no-interactsh", "-duc", "-rl", "5", "-timeout", "5", "-retries", "0"}, spec, nil
	case "httpx":
		url, err := assessmentWebURL(target, proposal.Scheme, proposal.Ports)
		if err != nil {
			return nil, AssessmentToolSpec{}, err
		}
		return []string{"httpx", "-u", url, "-json", "-silent", "-sc", "-title", "-td", "-rt", "-rl", "5", "-timeout", "5", "-retries", "0"}, spec, nil
	case "whatweb":
		url, err := assessmentWebURL(target, proposal.Scheme, proposal.Ports)
		if err != nil {
			return nil, AssessmentToolSpec{}, err
		}
		return []string{"whatweb", "--log-json=/dev/stdout", "--no-errors", "--quiet", url}, spec, nil
	case "subfinder":
		return []string{"subfinder", "-d", target, "-silent", "-json"}, spec, nil
	default:
		return nil, AssessmentToolSpec{}, fmt.Errorf("assessment tool %q has no safe command builder", proposal.Tool)
	}
}

func BuildAssessmentCommandPreview(proposal AssessmentTaskProposal, allowed, excluded []string) (AssessmentCommandPreview, error) {
	argv, spec, err := BuildAssessmentCommand(proposal, allowed, excluded)
	if err != nil {
		return AssessmentCommandPreview{}, err
	}
	target, err := normalizeAssessmentTarget(proposal.Target)
	if err != nil {
		return AssessmentCommandPreview{}, err
	}
	canonical := struct {
		Tool              string   `json:"tool"`
		Target            string   `json:"target"`
		Arguments         []string `json:"arguments"`
		ExecutionLocation string   `json:"executionLocation"`
		RequiresApproval  bool     `json:"requiresApproval"`
		ReadOnly          bool     `json:"readOnly"`
	}{
		Tool: spec.Name, Target: target, Arguments: argv,
		ExecutionLocation: spec.Location, RequiresApproval: spec.RequiresApproval, ReadOnly: spec.ReadOnly,
	}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return AssessmentCommandPreview{}, fmt.Errorf("encode command fingerprint: %w", err)
	}
	fingerprint := sha256.Sum256(encoded)
	return AssessmentCommandPreview{
		Tool: spec.Name, Target: target, Ports: append([]int(nil), proposal.Ports...),
		Path: proposal.Path, Scheme: strings.ToLower(strings.TrimSpace(proposal.Scheme)), Arguments: argv,
		Command: displayAssessmentCommand(argv), ExecutionLocation: spec.Location,
		RequiresApproval: spec.RequiresApproval, Fingerprint: hex.EncodeToString(fingerprint[:]),
		ReadOnly: spec.ReadOnly,
	}, nil
}

func displayAssessmentCommand(argv []string) string {
	quoted := make([]string, len(argv))
	for index, argument := range argv {
		if argument != "" && strings.IndexAny(argument, " \t\r\n'\"\\$`;&|<>*?(){}[]!~#") < 0 {
			quoted[index] = argument
			continue
		}
		quoted[index] = "'" + strings.ReplaceAll(argument, "'", "'\\''") + "'"
	}
	return strings.Join(quoted, " ")
}

func ParseAssessmentEvidence(tool, target, output string) ([]AssessmentEvidence, error) {
	if strings.TrimSpace(output) == "" {
		return []AssessmentEvidence{}, nil
	}
	if tool != "nuclei" && tool != "httpx" && tool != "whatweb" && tool != "subfinder" {
		return nil, fmt.Errorf("structured parsing is not supported for %q", tool)
	}
	evidence := make([]AssessmentEvidence, 0)
	if tool == "whatweb" && strings.HasPrefix(strings.TrimSpace(output), "[") {
		var values []map[string]any
		if err := json.Unmarshal([]byte(output), &values); err != nil {
			return nil, fmt.Errorf("%s output is not valid JSON: %w", tool, err)
		}
		for _, data := range values {
			evidence = append(evidence, AssessmentEvidence{Tool: tool, Target: target, Data: data})
		}
		return evidence, nil
	}
	scanner := bufio.NewScanner(strings.NewReader(output))
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		if strings.TrimSpace(scanner.Text()) == "" {
			continue
		}
		var data map[string]any
		if err := json.Unmarshal([]byte(scanner.Text()), &data); err != nil {
			return nil, fmt.Errorf("%s output is not valid JSON: %w", tool, err)
		}
		evidence = append(evidence, AssessmentEvidence{Tool: tool, Target: target, Data: data})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read %s output: %w", tool, err)
	}
	return evidence, nil
}

func assessmentSpec(name string) (AssessmentToolSpec, bool) {
	for _, spec := range assessmentToolSpecs {
		if spec.Name == strings.TrimSpace(name) {
			return spec, true
		}
	}
	return AssessmentToolSpec{}, false
}

func assessmentPorts(ports []int) (int, error) {
	if len(ports) == 0 {
		return 100, nil
	}
	if len(ports) != 1 || ports[0] < 1 || ports[0] > 1000 {
		return 0, errors.New("nmap top-port limit must be between 1 and 1000")
	}
	return ports[0], nil
}

var assessmentHostname = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?$`)

func normalizeAssessmentTarget(raw string) (string, error) {
	target := strings.ToLower(strings.TrimSuffix(raw, "."))
	if net.ParseIP(target) != nil {
		return target, nil
	}
	if len(target) > 253 || !assessmentHostname.MatchString(target) {
		return "", errors.New("target must be a hostname or IP, without options, URL, port or path")
	}
	for _, label := range strings.Split(target, ".") {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", errors.New("invalid hostname label")
		}
	}
	return target, nil
}

func assessmentScopeContains(target string, assets []string) bool {
	for _, asset := range assets {
		asset = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(asset, ".")))
		if asset == target || strings.HasPrefix(asset, "*.") && strings.HasSuffix(target, asset[1:]) {
			return true
		}
	}
	return false
}

func firstLine(output string) string {
	for _, line := range strings.Split(output, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return ""
}

var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func toolVersion(tool, output string) string {
	output = ansiEscape.ReplaceAllString(output, "")
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		lower := strings.ToLower(line)
		if line != "" && (strings.Contains(lower, "version") || tool == "httpx" && strings.HasPrefix(line, "Current")) {
			return line
		}
	}
	return firstLine(output)
}

func assessmentURLHost(target string) string {
	if strings.Contains(target, ":") {
		return "[" + target + "]"
	}
	return target
}

func assessmentHTTPSURL(target string) string {
	return "https://" + assessmentURLHost(target) + "/"
}

func assessmentWebURL(target, scheme string, ports []int) (string, error) {
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	if scheme == "" {
		scheme = "https"
	}
	if scheme != "http" && scheme != "https" {
		return "", errors.New("web scheme must be http or https")
	}
	port := ""
	if len(ports) > 0 {
		if len(ports) != 1 || ports[0] < 1 || ports[0] > 65535 {
			return "", errors.New("web port must be between 1 and 65535")
		}
		port = ":" + strconv.Itoa(ports[0])
	}
	return scheme + "://" + assessmentURLHost(target) + port + "/", nil
}
