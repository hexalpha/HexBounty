export interface ApiEvent {
    createdAt: string;
    eventType: string;
    message: string;
    payload: Record<string, unknown>;
    phase: string;
    runId: string;
    sequence: number;
    severity: string;
    stderr?: string;
    stdout?: string;
}

export interface ApiRun {
    allowedAssets: string[];
    authorizationConfirmed: boolean;
    autonomyMode?: 'MANUAL' | 'SEMI_AUTOMATIC' | 'FULLY_AUTOMATIC';
    createdAt: string;
    currentPhase: string;
    excludedAssets: string[];
    id: string;
    mode: 'read-only';
    notes: string;
    program: string;
    status: 'awaiting-approval' | 'cancelled' | 'complete' | 'failed' | 'queued' | 'running';
    target: string;
    updatedAt: string;
}

export interface ApiTool {
    binary: string;
    group: string;
    health: string;
    location: string;
    name: string;
    purpose: string;
    readOnly: boolean;
    requiresApproval: boolean;
    version: string;
}

export interface CommandPreview {
    arguments: string[];
    command: string;
    executionLocation: string;
    fingerprint: string;
    path?: string;
    ports?: number[];
    readOnly: boolean;
    requiresApproval: boolean;
    scheme?: 'http' | 'https';
    target: string;
    tool: string;
}

export interface Finding {
    createdAt: string;
    detectionType: string;
    evidenceId: number;
    id: string;
    remediation: string;
    reproductionNotes: string;
    runId: string;
    severity: string;
    target: string;
    tool: string;
    verificationStatus: string;
    workspaceId: string;
}

export interface ProposalUsage {
    outputTokens: number;
    promptTokens: number;
    totalTokens: number;
}

export interface RuntimeProvider {
    defaultModel: string;
    models: Array<{ name: string }>;
    name: string;
    type: string;
}

export interface WorkflowTask {
    completedAt?: string;
    durationMs: number;
    error?: string;
    evidence?: Array<{
        data: Record<string, unknown>;
        target: string;
        tool: string;
    }>;
    exitCode: number;
    id: string;
    runId: string;
    scheme?: 'http' | 'https';
    status: string;
    stderr?: string;
    stdout?: string;
    target: string;
    tool: string;
}

export function approveRun(
    runId: string,
    preview: CommandPreview,
): Promise<{ approved: boolean; executionStarted: boolean }> {
    return request(`/runs/${encodeURIComponent(runId)}/approvals`, {
        body: JSON.stringify({
            action: 'read-only-continuation',
            commandFingerprint: preview.fingerprint,
            path: preview.path,
            ports: preview.ports || [],
            scheme: preview.scheme,
            target: preview.target,
            tool: preview.tool,
        }),
        method: 'POST',
    });
}

export function assessmentCommandPreview(
    runId: string,
    tool: string,
    target: string,
    scheme: 'http' | 'https',
    port?: number,
    signal?: AbortSignal,
): Promise<{ approved: boolean; preview: CommandPreview }> {
    return request(`/runs/${encodeURIComponent(runId)}/command-preview`, {
        body: JSON.stringify({
            ports: port ? [port] : [],
            scheme,
            target,
            tool,
        }),
        method: 'POST',
        signal,
    });
}

export function cancelRun(runId: string): Promise<{ cancellationRequested: boolean }> {
    return request(`/runs/${encodeURIComponent(runId)}/executions/cancel`, {
        method: 'POST',
    });
}

export function createAssessment(
    runId: string,
    input: { port?: number; scheme?: 'http' | 'https'; target?: string } = {},
): Promise<{ jobId: string; taskIds: string[] }> {
    return request(`/runs/${encodeURIComponent(runId)}/assessments`, {
        body: JSON.stringify(input),
        method: 'POST',
    });
}

export function createRun(input: {
    allowedAssets: string[];
    authorizationConfirmed: boolean;
    excludedAssets: string[];
    notes: string;
    program: string;
    target: string;
}): Promise<ApiRun> {
    return request('/runs', {
        body: JSON.stringify({ ...input, mode: 'read-only' }),
        method: 'POST',
    });
}

export function executeRun(
    runId: string,
    proposal: {
        path?: string;
        ports?: number[];
        scheme?: 'http' | 'https';
        target: string;
        tool: string;
    },
): Promise<{ commandPreview: string; executionStarted: boolean }> {
    return request(`/runs/${encodeURIComponent(runId)}/executions`, {
        body: JSON.stringify(proposal),
        method: 'POST',
    });
}

export function exportReport(reportId: string, format: 'html' | 'json' | 'markdown' | 'pdf'): string {
    return `/api/v1/hex/workspace/reports/${encodeURIComponent(reportId)}/export/${format}`;
}

export function getRun(runId: string, signal?: AbortSignal): Promise<ApiRun> {
    return request(`/runs/${encodeURIComponent(runId)}`, { signal });
}

export function listCollection<T>(
    collection: 'artifacts' | 'models' | 'reports' | 'tools',
): Promise<Record<string, T[]>> {
    return request(`/${collection}`) as Promise<Record<string, T[]>>;
}

export function listEvents(runId: string, signal?: AbortSignal): Promise<{ events: ApiEvent[] }> {
    return request(`/runs/${encodeURIComponent(runId)}/events`, { signal });
}

export function listFindings(runId: string, signal?: AbortSignal): Promise<{ findings: Finding[] }> {
    return request(`/runs/${encodeURIComponent(runId)}/findings`, { signal });
}

export function listRuns(): Promise<{ runs: ApiRun[] }> {
    return request('/runs');
}

export async function listRuntimeProviders(): Promise<RuntimeProvider[]> {
    const response = await fetch('/api/v1/providers/', {
        credentials: 'include',
    });
    const body = (await response.json()) as {
        data?: Array<Record<string, unknown>>;
        msg?: string;
    };

    if (!response.ok) {
        throw new Error(body.msg || `Provider request failed (${response.status})`);
    }

    return (body.data || []).map((provider) => ({
        defaultModel: String(provider.default_model || provider.defaultModel || ''),
        models: Array.isArray(provider.models)
            ? provider.models
                  .filter((model): model is Record<string, unknown> => typeof model === 'object' && model !== null)
                  .map((model) => ({ name: String(model.name || '') }))
            : [],
        name: String(provider.name || ''),
        type: String(provider.type || ''),
    }));
}

export function listWorkflowTasks(runId: string, signal?: AbortSignal): Promise<{ tasks: WorkflowTask[] }> {
    return request(`/runs/${encodeURIComponent(runId)}/workflows`, { signal });
}

export function openRunStream(runId: string, onEvent: (event: ApiEvent) => void): EventSource {
    const source = new EventSource(`/api/v1/hex/workspace/runs/${encodeURIComponent(runId)}/events/stream`, {
        withCredentials: true,
    });
    source.addEventListener('workspace', (message) => {
        onEvent(JSON.parse((message as MessageEvent<string>).data) as ApiEvent);
    });

    return source;
}

export function proposeRun(
    runId: string,
    intent: string,
): Promise<{
    commandPreview: string;
    proposal: ProposalUsage & { target: string; tool: string };
    requiresApproval: boolean;
}> {
    return request(`/runs/${encodeURIComponent(runId)}/proposals`, {
        body: JSON.stringify({ intent }),
        method: 'POST',
    });
}

export async function request<T>(path: string, init?: RequestInit): Promise<T> {
    const response = await fetch(`/api/v1/hex/workspace${path}`, {
        credentials: 'include',
        headers: {
            'Content-Type': 'application/json',
            ...(init?.headers || {}),
        },
        ...init,
    });
    const body = (await response.json()) as { data?: T; msg?: string };

    if (!response.ok) {
        throw new Error(body.msg || `HexBounty API request failed (${response.status})`);
    }

    return body.data as T;
}

export function splitScope(value: string): string[] {
    return value
        .split(/\r?\n/)
        .map((item) => item.trim())
        .filter(Boolean);
}
