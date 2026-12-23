import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, expect, it, vi } from 'vitest';

import type { ApiRun } from './hexbounty-api';

import LabPanel, { type LabState } from './lab-panel';

const api = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('./hexbounty-api', () => api);
const run = { authorizationConfirmed: true, id: 'run-owned', target: '10.129.1.2' } as ApiRun;
let state: LabState;
beforeEach(() => {
    api.request.mockReset();
    state = {
        capabilities: [{ available: true, binary: '/usr/lib/nmap/nmap', name: 'lab_nmap', requiresApproval: true }],
        connection: { connected: false, reason: 'No authorized lab registered; no network test is enabled' },
        operations: [],
        plans: [],
    };
    api.request.mockImplementation(() => Promise.resolve(structuredClone(state)));
});
const mount = () =>
    render(
        <MemoryRouter>
            <LabPanel run={run} />
        </MemoryRouter>,
    );
it('shows only real unconfigured status and disables network actions without operator scope', async () => {
    mount();
    expect(await screen.findByText(/Lab connection: No authorized lab/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Propose command for approval' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Register scope only' })).toBeDisabled();
    expect(screen.getByText('No lab operation has been proposed or executed.')).toBeInTheDocument();
    expect(api.request.mock.calls.every(([, init]) => !init?.method || init.method === 'GET')).toBe(true);
});
it('requires a separate exact approval and does not execute while disconnected', async () => {
    const user = userEvent.setup();
    state.scope = {
        expiresAt: Date.now() / 1000 + 300,
        machine: 'Operator assigned fixture',
        permissionReference: 'operator:permission-document',
        platform: 'htb',
        ports: [80],
        rulesUrl: 'https://www.hackthebox.com/',
        targetIp: run.target,
        vpnInterface: 'tun0',
    };
    state.operations = [
        {
            argv: ['/usr/lib/nmap/nmap', '--unprivileged', '-sT', run.target],
            fingerprint: 'exact-command',
            id: 'op1',
            status: 'proposed',
            targetIp: run.target,
            tool: 'lab_nmap',
            verified: false,
        },
    ];
    api.request.mockImplementation((path, init) => {
        if (path.endsWith('/approve')) {
            expect(JSON.parse(init.body)).toEqual({ fingerprint: 'exact-command' });
            const first = state.operations[0];

            if (!first) {
                throw new Error('missing fixture operation');
            }

            first.status = 'approved';

            return Promise.resolve({ approved: true });
        }

        return Promise.resolve(structuredClone(state));
    });
    mount();
    await user.click(await screen.findByRole('button', { name: 'Approve exact lab command' }));
    expect(await screen.findByRole('button', { name: 'Execute approved operation' })).toBeDisabled();
    expect(api.request.mock.calls.some(([path]) => path.endsWith('/execute'))).toBe(false);
    state.connection = { connected: true, reason: 'Verified assigned-IP route' };
    await user.click(screen.getByRole('button', { name: 'Refresh lab status' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Execute approved operation' })).toBeEnabled());
});
it('renders actual evidence and verification without asserting a vulnerability', async () => {
    state.operations = [
        {
            argv: ['/usr/bin/curl', 'http://10.129.1.2:80/'],
            fingerprint: 'fp',
            id: 'op1',
            result: {
                durationMs: 12,
                evidenceId: 'lab-evidence:op1',
                exitCode: 0,
                observations: [{ kind: 'http_response', status: 200 }],
                stderr: '',
                stdout: 'HTTP/1.1 200 OK',
            },
            status: 'complete',
            targetIp: run.target,
            tool: 'lab_curl',
            verified: true,
        },
    ];
    mount();
    expect(await screen.findByText('HTTP/1.1 200 OK')).toBeInTheDocument();
    expect(screen.getByText(/lab-evidence:op1/)).toBeInTheDocument();
    expect(
        screen.getByText('Operator-verified observation. No vulnerability automatically asserted.'),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Generate verified observation report' })).toBeEnabled();
});

it('renders dependency-aware model proposals without executing them', async () => {
    state.plans = [
        {
            data: {
                objective: 'Inspect the owned fixture',
                workflow: {
                    steps: [
                        { dependsOn: [], reason: 'Inspect headers', tool: 'lab_curl' },
                        { dependsOn: [0], reason: 'Inspect the approved port', tool: 'lab_nmap' },
                    ],
                    summary: 'Two bounded checks',
                },
            },
            id: 'plan-two',
            status: 'complete',
        },
    ];
    mount();
    expect(await screen.findByText(/2. lab_nmap: Inspect the approved port/)).toBeInTheDocument();
    expect(api.request.mock.calls.every(([, init]) => !init?.method || init.method === 'GET')).toBe(true);
});

it('requires a rationale and sends explicit false-positive review', async () => {
    state.operations = [
        {
            argv: ['/usr/bin/curl'],
            fingerprint: 'review-fp',
            id: 'observed',
            result: { evidenceId: 'lab-evidence:observed', exitCode: 0 },
            status: 'complete',
            targetIp: run.target,
            tool: 'lab_curl',
            verified: false,
        },
    ];
    const user = userEvent.setup();
    mount();
    const review = await screen.findByRole('button', { name: 'false positive' });
    expect(review).toBeDisabled();
    await user.type(
        screen.getByRole('textbox', { name: 'Review rationale' }),
        'Response is informational; no vulnerability verified.',
    );
    await user.click(review);
    expect(
        api.request.mock.calls.some(
            ([path, init]) =>
                path.endsWith('/observed/review') && JSON.parse(init.body).disposition === 'false_positive',
        ),
    ).toBe(true);
});
it('reconciles interrupted execution without authorizing or executing a retry', async () => {
    state.operations = [
        {
            argv: ['/usr/bin/curl', 'http://127.0.0.1:8080/'],
            fingerprint: 'exact',
            id: 'uncertain',
            recovery: {
                approvalExpired: true,
                automaticRedispatchAllowed: false,
                evidenceIntegrityValid: false,
                outcome: 'unknown',
                process: { reason: 'Legacy claim has no process receipt.', state: 'unknown' },
            },
            status: 'needs_review',
            targetIp: '127.0.0.1',
            tool: 'lab_curl',
            verified: false,
        },
    ];
    const user = userEvent.setup();
    mount();
    const close = await screen.findByRole('button', { name: 'Close review with unknown outcome' });
    expect(close).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Propose fresh retry (approval required)' })).not.toBeInTheDocument();
    await user.type(
        screen.getByRole('textbox', { name: 'Review rationale' }),
        'Retained output is incomplete; preserve the unknown outcome.',
    );
    await user.click(close);
    expect(
        api.request.mock.calls.some(
            ([path, init]) => path.endsWith('/uncertain/recover') && JSON.parse(init.body).action === 'close_unknown',
        ),
    ).toBe(true);
    expect(api.request.mock.calls.some(([path]) => path.endsWith('/execute') || path.endsWith('/approve'))).toBe(false);
});
it('blocks interrupted review closure while the recorded process is alive', async () => {
    state.operations = [
        {
            argv: ['curl'],
            fingerprint: 'exact',
            id: 'alive',
            recovery: {
                approvalExpired: true,
                automaticRedispatchAllowed: false,
                evidenceIntegrityValid: false,
                outcome: 'unknown',
                process: { reason: 'Recorded process still exists.', state: 'alive' },
            },
            status: 'needs_review',
            targetIp: '127.0.0.1',
            tool: 'lab_curl',
            verified: false,
        },
    ];
    const user = userEvent.setup();
    mount();
    await screen.findByText(/Process: alive/);
    await user.type(
        screen.getByRole('textbox', { name: 'Review rationale' }),
        'Inspect before any closure or retry proposal.',
    );
    expect(screen.getByRole('button', { name: 'Close review with unknown outcome' })).toBeDisabled();
});
it('offers an explicit testing window and keeps external passive providers disabled', async () => {
    const user = userEvent.setup();
    mount();
    await screen.findByRole('button', { name: 'Register scope only' });
    expect(screen.getByLabelText('Testing window start')).toHaveAttribute('type', 'datetime-local');
    const platform = screen.getByRole('combobox', { name: 'Platform' });
    await user.selectOptions(platform, 'OWNED_REMOTE_LAB');
    expect(screen.getByRole('checkbox', { name: 'lab_subfinder' })).toBeDisabled();
    expect(screen.getByRole('checkbox', { name: 'lab_whatweb' })).toBeEnabled();
    expect(screen.getByRole('checkbox', { name: /I authorize passive discovery through/ })).toBeDisabled();
    expect(screen.getByText(/External passive services are disabled/)).toBeInTheDocument();
    expect(api.request.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(false);
});

it('launches a manually delegated operation without a second command approval', async () => {
    const user = userEvent.setup();
    state.scope = {
        executionMode: 'MANUAL',
        expiresAt: Date.now() / 1000 + 300,
        initialAuthorization: true,
        machine: 'Owned fixture',
        permissionReference: 'operator:initial',
        platform: 'LOCAL_LAB',
        ports: [80],
        rulesUrl: 'operator',
        targetIp: run.target,
        vpnInterface: 'lo',
    };
    state.connection = { connected: true, reason: 'Owned fixture' };
    state.operations = [
        {
            argv: ['/usr/bin/curl', run.target],
            fingerprint: 'bound',
            id: 'manual-op',
            status: 'proposed',
            targetIp: run.target,
            tool: 'lab_curl',
            verified: false,
        },
    ];
    mount();
    await user.click(await screen.findByRole('button', { name: 'Launch authorized operation' }));
    await waitFor(() =>
        expect(api.request).toHaveBeenCalledWith(
            '/runs/run-owned/lab/operations/manual-op/launch',
            expect.objectContaining({ method: 'POST' }),
        ),
    );
    expect(api.request.mock.calls.some(([path]) => path.endsWith('/approve'))).toBe(false);
});

it('approves an assisted initial plan using its exact persisted fingerprint', async () => {
    const user = userEvent.setup();
    state.scope = {
        executionMode: 'ASSISTED',
        expiresAt: Date.now() / 1000 + 300,
        initialAuthorization: true,
        machine: 'Owned fixture',
        permissionReference: 'operator:initial',
        platform: 'LOCAL_LAB',
        ports: [80],
        rulesUrl: 'operator',
        targetIp: run.target,
        vpnInterface: 'lo',
    };
    state.connection = { connected: true, reason: 'Owned fixture' };
    state.automation = {
        mode: 'ASSISTED',
        planFingerprint: 'exact-fingerprint',
        planId: 'owned-plan',
        status: 'awaiting_plan_approval',
    };
    mount();
    await user.click(await screen.findByRole('button', { name: /Approve initial plan/ }));
    await waitFor(() =>
        expect(api.request).toHaveBeenCalledWith(
            '/runs/run-owned/lab/assessment',
            expect.objectContaining({
                body: JSON.stringify({
                    action: 'approve_plan',
                    fingerprint: 'exact-fingerprint',
                    planId: 'owned-plan',
                }),
                method: 'POST',
            }),
        ),
    );
});

it('loads reviewed CLI choices from the protected host registry without dispatching', async () => {
    api.request.mockImplementation((path: string) => Promise.resolve(path.startsWith('/kali/capabilities') ? { reviewedProfiles: ['identity', 'ffuf-version'] } : structuredClone(state)));
    mount();
    expect(await screen.findByRole('option', { name: 'ffuf-version' })).toBeInTheDocument();
    expect(api.request.mock.calls.every(([, init]) => !init?.method || init.method === 'GET')).toBe(true);
});

it('shows the pending reconnaissance gate and the persisted report', async () => {
    state.reconnaissanceReport = { required: true, status: 'pending', reason: 'A successful passive discovery receipt is required' };
    const view = mount();
    expect(await screen.findByText('Reconnaissance report · pending')).toBeInTheDocument();
    expect(screen.getByText('A successful passive discovery receipt is required')).toBeInTheDocument();
    view.unmount();
    state.reconnaissanceReport = { required: true, status: 'ready', report: { scopeId: 'owned-scope', candidates: [] } };
    mount();
    expect(await screen.findByText('Reconnaissance report · ready')).toBeInTheDocument();
    expect(screen.getByText('View reconnaissance report')).toBeInTheDocument();
});
