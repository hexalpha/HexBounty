import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, expect, it, vi } from 'vitest';
const fake = vi.hoisted(() => ({ call: vi.fn(), state: {} as Record<string, unknown> }));
vi.mock('./api', () => ({ api: fake.call, API: '/api/v1/hex/workspace', refreshHistory: vi.fn() }));
vi.mock('@/pages/hexbounty/hexbounty-api', () => ({
    listEvents: async () => ({ events: [] }),
    openRunStream: () => ({ close: vi.fn() }),
}));
vi.mock('@/components/shared/terminal/terminal', () => ({ default: () => null }));
vi.mock('@/pages/hexbounty/lab-panel', () => ({ default: () => null }));
vi.mock('@/pages/hexbounty/operator-terminal', () => ({ default: () => null }));
vi.mock('@/pages/hexbounty/website-results', () => ({ default: () => null }));
import WorkSession from './work-session';
beforeEach(() => {
    fake.call.mockReset();
    fake.state = {
        automation: { mode: 'MANUAL', status: 'ready' },
        capabilities: [{ available: true, name: 'lab_curl', scopePermitted: true }],
        operations: [],
        plans: [],
        reconnaissanceRegistry: [
            { availability: 'available', categories: ['port-discovery'], executionState: 'reviewed_adapter', name: 'Nmap', toolId: 'lab_nmap', version: '7.99' },
            { availability: 'installed_inventory_only', categories: ['web crawling'], executionState: 'inventory_only', name: 'Katana', toolId: null, version: '1.8' },
        ],
        scope: {
            executionMode: 'MANUAL',
            toolDefaults: { lab_curl: { path: '/owned/', port: 18772, scheme: 'http' } },
        },
    };
    fake.call.mockImplementation(async (path: string) =>
        path.endsWith('/lab')
            ? fake.state
            : path.endsWith('/work')
              ? { intensity: 'HIGH', objective: 'Inspect only my owned fixture' }
              : path.endsWith('/research')
                ? { items: [] }
                : { createdAt: new Date().toISOString(), program: 'Owned manual run', target: '127.0.0.1' },
    );
});

function setup() {
    render(
        <MemoryRouter initialEntries={['/work/owned']}>
            <Routes>
                <Route
                    element={<WorkSession />}
                    path="/work/:runId"
                />
            </Routes>
        </MemoryRouter>,
    );
}

it('proposes the approved exact path and port in manual Work', async () => {
    const user = userEvent.setup();
    setup();
    await user.click(await screen.findByRole('button', { name: 'Details' }));
    await screen.findByRole('button', { name: 'Propose action' });
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Reviewed manual tool' })).toHaveValue('lab_curl'));
    await user.click(screen.getByRole('button', { name: 'Propose action' }));
    await waitFor(() =>
        expect(fake.call).toHaveBeenCalledWith(
            '/runs/owned/lab/operations',
            expect.objectContaining({
                body: JSON.stringify({ path: '/owned/', port: 18772, scheme: 'http', tool: 'lab_curl' }),
                method: 'POST',
            }),
        ),
    );
});
it('shows the host registry and distinguishes inventory from executable adapters', async () => {
    setup();
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Details' }));
    expect(await screen.findByText('Assessment tool availability')).toBeInTheDocument();
    expect(screen.getByText('Nmap · 7.99')).toBeInTheDocument();
    expect(screen.getByText('installed · execution not enabled')).toBeInTheDocument();
});
it('allows cancellation while the synchronous launch request is pending', async () => {
    fake.state.operations = [{ argv: [], fingerprint: 'owned', id: 'owned-op', status: 'approved', tool: 'lab_curl' }];
    const original = fake.call.getMockImplementation()!;
    let finish: ((value: unknown) => void) | undefined;
    fake.call.mockImplementation((path: string, ...args: unknown[]) => {
        if (path.endsWith('/launch')) {
            return new Promise((resolve) => {
                finish = resolve;
            });
        }

        if (path.endsWith('/cancel')) {
            finish?.({ status: 'cancelled' });

            return Promise.resolve({ cancelRequested: true });
        }

        return original(path, ...args);
    });
    const user = userEvent.setup();
    setup();
    await user.click(await screen.findByRole('button', { name: 'Details' }));
    await user.click(await screen.findByRole('button', { name: 'Run approved action' }));
    await waitFor(() => expect(finish).toBeDefined());
    const cancel = screen.getByRole('button', { name: 'Cancel operation owned-op' });
    expect(cancel).toBeEnabled();
    await user.click(cancel);
    await waitFor(() =>
        expect(fake.call).toHaveBeenCalledWith(
            '/runs/owned/lab/operations/owned-op/cancel',
            expect.objectContaining({ method: 'POST' }),
        ),
    );
});

it('shows verified local dependencies while worker setup is pending', async () => {
    fake.state.reconnaissanceRegistry = [
        { availability: 'unavailable', categories: [], executionState: 'unavailable', name: 'gau', toolId: null,
          localInstallation: { status: 'verified', version: 'v2.2.4' } },
    ];
    setup();
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Details' }));
    expect(await screen.findByText('gau · v2.2.4')).toBeInTheDocument();
    expect(screen.getByText('local install verified · worker setup required')).toBeInTheDocument();
});

it('shows a durable stop request and disables repeated cancellation', async () => {
    fake.state.operations = [{ argv: [], fingerprint: 'owned', id: 'owned-op', status: 'running', tool: 'lab_curl', cancelRequested: true }];
    setup();
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Details' }));
    expect(await screen.findByText('Stop requested')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Cancel operation owned-op' })).toBeDisabled();
});

it('shows phase gaps instead of implying that one completed scanner finished the assessment', async () => {
    fake.state.automation = { mode: 'AUTONOMOUS', status: 'complete' };
    fake.state.coverage = { completed: 1, pending: 2, phases: [{ phase: 'service_enumeration', status: 'complete', tools: ['lab_nmap'] }, { phase: 'vulnerability_assessment', status: 'pending', tools: ['lab_zap'] }], tools: [{ tool: 'lab_zap', phase: 'vulnerability_assessment', status: 'pending', reason: 'Ready within approved scope', operationIds: [] }], limitation: 'Retained execution only' };
    setup();
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Details' }));
    expect(await screen.findByLabelText('Assessment phase coverage')).toHaveTextContent('1 tools completed · 2 remaining');
    expect(screen.getByText('Assessment incomplete')).toBeInTheDocument();
    expect(screen.getByText('vulnerability assessment · pending')).toBeInTheDocument();
});

it('opens a permission popup for a bound plan and approves only its exact fingerprint on click', async () => {
    fake.state.scope = { executionMode: 'ASSISTED', scopeId: 'scope-1' };
    fake.state.automation = { status: 'awaiting_plan_approval', planId: 'plan-1', planFingerprint: 'signed-plan', steps: [{ id: 'op-1', fingerprint: 'signed-op' }] };
    fake.state.operations = [{ id: 'op-1', scopeId: 'scope-1', fingerprint: 'signed-op', tool: 'lab_cli', status: 'proposed', argv: ['/usr/bin/id'] }];
    setup();
    expect(await screen.findByRole('dialog', { name: 'Permission requested' })).toHaveTextContent('/usr/bin/id');
    expect(fake.call.mock.calls.filter((call) => call[1]?.method === 'POST')).toHaveLength(0);
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Later' }));
    await user.click(screen.getByRole('button', { name: 'Review approval' }));
    await user.click(screen.getByRole('button', { name: 'Approve plan' }));
    expect(fake.call).toHaveBeenCalledWith('/runs/owned/lab/assessment', {
        method: 'POST',
        body: JSON.stringify({ action: 'approve_plan', planId: 'plan-1', fingerprint: 'signed-plan' }),
    });
});
