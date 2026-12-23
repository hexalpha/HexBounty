import { act, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';

import Workspace from './workspace';
const api = vi.hoisted(() => ({
    listEvents: vi.fn(),
    listRuns: vi.fn(),
    listRuntimeProviders: vi.fn(),
    listWorkflowTasks: vi.fn(),
}));
vi.mock('./hexbounty-api', () => api);
vi.mock('./assessment-health', () => ({ default: () => null }));
afterEach(() => {
    vi.clearAllTimers();
    vi.useRealTimers();
});
it('refreshes persisted run progress and counts actual latest-run audit events', async () => {
    vi.useFakeTimers();
    const run = {
        currentPhase: 'recon',
        id: 'owned-run',
        mode: 'read-only',
        program: 'Owned assessment',
        status: 'running',
        target: '127.0.0.1',
    };
    api.listRuns.mockResolvedValue({ runs: [run] });
    api.listRuntimeProviders.mockResolvedValue([{ name: 'local' }]);
    api.listWorkflowTasks.mockResolvedValue({ tasks: [] });
    api.listEvents.mockResolvedValue({
        events: [{ eventType: 'audit' }, { eventType: 'execution' }, { eventType: 'audit' }],
    });
    await act(async () => {
        render(
            <MemoryRouter>
                <Workspace />
            </MemoryRouter>,
        );
    });
    expect(screen.getByText('Audit events').parentElement).toHaveTextContent('2');
    expect(screen.getByText('1 provider(s) configured')).toBeInTheDocument();
    api.listRuns.mockResolvedValue({ runs: [{ ...run, currentPhase: 'reporting', status: 'complete' }] });
    await act(async () => {
        await vi.advanceTimersByTimeAsync(10000);
    });
    expect(api.listRuns).toHaveBeenCalledTimes(2);
    expect(screen.getByText(/127.0.0.1.*complete/)).toBeInTheDocument();
    expect(screen.getByText('100%')).toBeInTheDocument();
});

it('clears latest-run job and audit counts when the backend returns no runs', async () => {
    vi.clearAllMocks(); vi.useFakeTimers();
    api.listRuns.mockResolvedValue({ runs: [{ currentPhase: 'recon', id: 'old', program: 'Old run', status: 'running', target: '127.0.0.1' }] });
    api.listRuntimeProviders.mockResolvedValue([{ name: 'local' }]);
    api.listWorkflowTasks.mockResolvedValue({ tasks: [{ status: 'queued' }] });
    api.listEvents.mockResolvedValue({ events: [{ eventType: 'audit' }, { eventType: 'audit' }] });
    await act(async () => { render(<MemoryRouter><Workspace /></MemoryRouter>); });
    expect(screen.getByText('Queued jobs').parentElement).toHaveTextContent('1');
    api.listRuns.mockResolvedValue({ runs: [] });
    await act(async () => { await vi.advanceTimersByTimeAsync(10000); });
    expect(screen.getByText('Queued jobs').parentElement).toHaveTextContent('0');
    expect(screen.getByText('Audit events').parentElement).toHaveTextContent('0');
});

it('removes the previous refresh error after authenticated workspace data recovers', async () => {
    vi.clearAllMocks(); vi.useFakeTimers();
    api.listRuns.mockRejectedValue(new Error('Runs offline'));
    api.listRuntimeProviders.mockResolvedValue([]);
    await act(async () => { render(<MemoryRouter><Workspace /></MemoryRouter>); });
    expect(screen.getByText(/Runs offline/)).toBeInTheDocument();
    api.listRuns.mockResolvedValue({ runs: [] });
    await act(async () => { await vi.advanceTimersByTimeAsync(10000); });
    expect(screen.queryByText(/Runs offline/)).not.toBeInTheDocument();
});
