import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';

export interface AssessmentScope {
    allowed: string;
    authorized: boolean;
    enabled: boolean;
    excluded: string;
    target: string;
}

export default function AssessmentBrief({
    disabled,
    onChange,
    value,
}: {
    disabled: boolean;
    onChange: (scope: AssessmentScope) => void;
    value: AssessmentScope;
}) {
    return (
        <div className="rounded-xl border border-cyan-500/20 bg-cyan-500/[0.03] p-4">
            <div className="flex items-center gap-3">
                <Checkbox
                    checked={value.enabled}
                    disabled={disabled}
                    id="assessment-brief-enabled"
                    onCheckedChange={(enabled) => onChange({ ...value, enabled: enabled === true })}
                />
                <Label htmlFor="assessment-brief-enabled">Prepare a step-by-step assessment plan</Label>
            </div>
            {value.enabled && (
                <div className="mt-4 grid gap-3">
                    <p className="text-muted-foreground text-xs leading-5">
                        Starts in enforced planning-only mode: no target requests, scans, installs, browser research or
                        terminal commands are allowed. The flow must show its proposed command and wait for explicit
                        approval before each command runs in the real Kali terminal.
                    </p>
                    <Label htmlFor="assessment-target">Target URL</Label>
                    <Input
                        disabled={disabled}
                        id="assessment-target"
                        onChange={(event) => onChange({ ...value, target: event.target.value })}
                        placeholder="https://app.example.test"
                        value={value.target}
                    />
                    <Label htmlFor="assessment-allowed">Allowed assets and program rules</Label>
                    <Textarea
                        disabled={disabled}
                        id="assessment-allowed"
                        onChange={(event) => onChange({ ...value, allowed: event.target.value })}
                        placeholder="Authorized hosts, paths, request limits and time window"
                        value={value.allowed}
                    />
                    <Label htmlFor="assessment-excluded">Excluded assets</Label>
                    <Input
                        disabled={disabled}
                        id="assessment-excluded"
                        onChange={(event) => onChange({ ...value, excluded: event.target.value })}
                        placeholder="Third parties, paths or operations outside scope"
                        value={value.excluded}
                    />
                    <div className="flex items-center gap-3">
                        <Checkbox
                            checked={value.authorized}
                            disabled={disabled}
                            id="assessment-authorized"
                            onCheckedChange={(authorized) => onChange({ ...value, authorized: authorized === true })}
                        />
                        <Label htmlFor="assessment-authorized">I am authorized to assess the listed assets.</Label>
                    </div>
                </div>
            )}
        </div>
    );
}

export function buildAssessmentBrief(scope: AssessmentScope): string {
    if (!scope.enabled) {
        return '';
    }

    let target: URL;

    try {
        target = new URL(scope.target.trim());
    } catch {
        throw new Error('Enter a full HTTP or HTTPS target URL.');
    }

    if (!['http:', 'https:'].includes(target.protocol) || target.username || target.password) {
        throw new Error('Use an HTTP or HTTPS URL without credentials.');
    }

    if (!scope.authorized || !scope.allowed.trim()) {
        throw new Error('Confirm authorization and specify the allowed assets before preparing a plan.');
    }

    return `Prepare an evidence-based, authorized security assessment PLAN for the following operator-supplied scope:
${JSON.stringify({ allowedAssets: scope.allowed.trim(), excludedAssets: scope.excluded.trim(), target: target.href })}

Start with planning only. Do not execute target requests, scans, installs, payloads or account actions from this brief. Present the plan and use the human-input mechanism to request explicit approval before execution. An authorization checkbox is not approval for any individual command.

Plan phases in order: intake and scope confirmation; reconnaissance; asset and endpoint inventory; service and web checks; authentication/session review only when credentials and approval are supplied; manual validation of suspected findings; evidence capture; reporting; cleanup. Create visible tasks/subtasks using the existing workflow. Task state must reflect actual results, not assumed completion. After every major phase give a checkpoint with scope status, commands run, request count, tools and versions, findings, failures and remaining work.

For every proposed command show its purpose, exact command, target, expected effect, limits and evidence path. Resolve scope including redirects, DNS results, third-party hosts and exclusions before any approved execution. Do not expand scope. Respect program rules, time windows and rate limits. Do not bypass existing tool restrictions or use public search/browser tools if disabled.

Select tools by the approved scope and actual need; do not run a checklist blindly. Candidate categories include amass/subfinder/assetfinder/dnsx; httpx/WhatWeb; nmap safe scripts/naabu; gau/waybackurls/katana; low-rate ffuf/feroxbuster; non-destructive nuclei templates; testssl.sh/nikto; JavaScript, API and source-map review; and passive Burp Suite/ZAP. Code or container checks require operator-supplied source or images. Active proxy scans need separate approval.

Check installed tools before proposing installation. Research tool versions only from official Kali/Debian packages, official project documentation or official release repositories. Cite the source and distinguish metadata from tested availability. Propose one specific source/version/checksum and ask approval before any install or update. Verify disk space and preserve existing tools/configuration. Do not use cracked software, unknown binaries, curl-pipe-shell installers or arbitrary model-generated download URLs. GUI or licensed tools may need manual setup.

Stream approved commands through the existing terminal one at a time. Set a descriptive user-agent, timeout and conservative rate limit. Record timestamp, request count, target, actual stdout/stderr, exit status and evidence location; never expose secrets or hidden model reasoning. Stop on target distress, redirects/resolved addresses outside scope or exceeded limits. Do not silently continue failed steps. No brute force, password spraying, phishing, credential/token theft, denial of service, destructive fuzzing, persistence, malware, shell installation, real-user-data access/extraction, scope expansion or weaponized exploitation.

For suspected SQL injection, SSRF, command injection, file upload, auth bypass or RCE, begin with a non-destructive detection request. Before any validation, present the exact URL/request, preconditions, expected effect and stop condition for approval. Use a minimal proof that avoids sensitive data. Keep sqlmap, ZAP and Burp rate-limited and scoped. Manually reproduce tool alerts before treating them as findings.

Draft Markdown and JSON reports only from collected evidence: scope, methodology, tool versions, timestamps, findings, severity rationale, affected URL, minimal reproduction, impact, remediation, references, limitations and cleanup. Keep unverified candidates separate. A tool alert is not a confirmed finding; report no confirmed findings if none were demonstrated. Never promise a bug or fabricate a successful assessment.

Operator context follows (it does not remove the planning/approval boundary):\n`;
}
