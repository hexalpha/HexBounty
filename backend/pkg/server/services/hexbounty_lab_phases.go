package services

// phaseTools narrows model choice to the earliest unfinished approved phase.
// It never grants methods, invents steps or overrides an operator stop.
func phaseTools(available []string) (string, []string) {
	phases := []struct {
		name  string
		tools []string
	}{
		{"environment", []string{"lab_cli"}},
		{"reconnaissance", []string{"lab_subfinder", "lab_dig", "lab_whois"}},
		{"service_enumeration", []string{"lab_naabu", "lab_nmap"}},
		{"web_enumeration", []string{"lab_curl", "lab_httpx", "lab_whatweb", "lab_web", "lab_browser", "lab_ffuf", "lab_feroxbuster"}},
		{"vulnerability_assessment", []string{"lab_openssl", "lab_nuclei", "lab_zap"}},
		{"controlled_validation", []string{"lab_train", "lab_sqlmap", "lab_replay", "lab_privileged"}},
	}
	for _, phase := range phases {
		var names []string
		for _, name := range available {
			for _, candidate := range phase.tools {
				if name == candidate {
					names = append(names, name)
					break
				}
			}
		}
		if len(names) > 0 {
			return phase.name, names
		}
	}
	return "analysis", available
}
