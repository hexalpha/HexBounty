export interface WorkspacePhase {
    detail: string;
    key: string;
    label: string;
    status: WorkspacePhaseStatus;
}

export type WorkspacePhaseStatus = 'active' | 'blocked' | 'complete' | 'queued';

export interface WorkspaceRun {
    allowedAssets: string;
    createdAt: string;
    excludedAssets: string;
    id: string;
    mode: 'read-only';
    notes: string;
    program: string;
    status: 'awaiting-approval' | 'complete' | 'running';
    target: string;
}

export const WORKSPACE_PHASES: WorkspacePhase[] = [
    { detail: 'Scope received and recorded.', key: 'intake', label: 'Intake', status: 'complete' },
    { detail: 'Allowed and excluded assets reviewed.', key: 'scope', label: 'Scope check', status: 'complete' },
    {
        detail: 'Read-only execution boundary confirmed.',
        key: 'environment',
        label: 'Environment check',
        status: 'complete',
    },
    { detail: 'Tool health is being evaluated.', key: 'dependency', label: 'Dependency check', status: 'active' },
    { detail: 'Read-only actions only.', key: 'recon', label: 'Recon', status: 'queued' },
    { detail: 'Waiting for collected evidence.', key: 'analysis', label: 'Analysis', status: 'queued' },
    {
        detail: 'Explicit approval is required before validation.',
        key: 'approval',
        label: 'Human approval',
        status: 'blocked',
    },
    { detail: 'Intrusive actions are disabled by default.', key: 'validation', label: 'Validation', status: 'blocked' },
    { detail: 'Artifacts will be attached to the run.', key: 'evidence', label: 'Evidence', status: 'queued' },
    { detail: 'Draft findings remain reviewable.', key: 'reporting', label: 'Reporting', status: 'queued' },
    { detail: 'Retention policy applies after completion.', key: 'archive', label: 'Archive', status: 'queued' },
];

export const DEMO_RUN: WorkspaceRun = {
    allowedAssets: 'demo.example.test\napi.demo.example.test',
    createdAt: '2026-10-22T08:00:00.000Z',
    excludedAssets: '*.admin.demo.example.test\n/production/*',
    id: 'demo-hex-001',
    mode: 'read-only',
    notes: 'Seeded read-only run. No network action is executed by this demo.',
    program: 'HexBounty demo program',
    status: 'awaiting-approval',
    target: 'demo.example.test',
};

export const DEMO_LOGS = [
    { message: 'Scope intake created for demo.example.test.', phase: 'intake', severity: 'INFO', time: '08:00:02' },
    {
        message: 'Excluded asset rules loaded; no validation permission present.',
        phase: 'scope',
        severity: 'INFO',
        time: '08:00:03',
    },
    { message: 'Read-only execution boundary confirmed.', phase: 'environment', severity: 'INFO', time: '08:00:04' },
    {
        message: 'Human approval required before any validation step.',
        phase: 'approval',
        severity: 'WARN',
        time: '08:00:05',
    },
];

export const DEMO_TOOLS = [
    { health: 'ready', name: 'curl', purpose: 'HTTP metadata checks', version: 'available' },
    { health: 'missing', name: 'dnsx', purpose: 'Approved DNS inventory', version: 'not installed' },
    { health: 'gated', name: 'nmap', purpose: 'Read-only service inventory', version: 'available' },
    { health: 'ready', name: 'report-writer', purpose: 'Evidence-backed drafts', version: 'internal' },
];

export const DEMO_ARTIFACTS = [
    { kind: 'Scope manifest', name: 'scope.json', size: '2.1 KB', status: 'verified' },
    { kind: 'Terminal output', name: 'environment-check.txt', size: '1.4 KB', status: 'verified' },
    { kind: 'Run notes', name: 'readme.md', size: '0.8 KB', status: 'draft' },
];

export function phaseStatusLabel(status: WorkspacePhaseStatus): string {
    return {
        active: 'Active',
        blocked: 'Approval required',
        complete: 'Complete',
        queued: 'Queued',
    }[status];
}
