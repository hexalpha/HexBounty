import { act, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';

import ApplicationControlCenter from './application-control-center';
const api = vi.hoisted(() => ({ listRuns: vi.fn(), request: vi.fn() }));
vi.mock('./hexbounty-api', () => api);
it('requires run context and displays actual failed receipts without claiming installed means connected', async () => {
    api.listRuns.mockResolvedValue({ runs: [{ id: 'owned', program: 'Owned acceptance' }] });
    const receipt = { application: 'burp', diagnostic: 'Adapter unavailable', sha256: 'receipt-hash', status: 'failed', testedAt: 100 };
    api.request.mockImplementation(async (_path: string, options: { body: string }) => JSON.parse(options.body).operation === 'report' ? { id: 'persisted-report' } : JSON.parse(options.body).operation === 'test' ? receipt : { applications: [{ capabilities: ['Metadata'], configured: false, diagnostic: 'Configure adapter', id: 'burp', installed: true, name: 'Burp Suite', path: '/usr/bin/burpsuite' }], history: [] });
    render(<MemoryRouter><ApplicationControlCenter /></MemoryRouter>);
    await screen.findByText(/Owned acceptance/);
    expect(api.request).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText('Application run context'), { target: { value: 'owned' } });
    await screen.findByText(/Connection not tested/);
    fireEvent.click(screen.getByRole('button', { name: 'Test Burp Suite connection' }));
    await screen.findByText(/receipt-hash/);
    expect(screen.getByText(/Connection receipt/)).toHaveTextContent('failed');
    fireEvent.click(screen.getByRole('button', { name: 'Persist selected receipt and create report' }));
    await screen.findByText(/persisted-report/);
    expect(screen.getByRole('link', { name: 'json' })).toHaveAttribute('href', '/api/v1/hex/workspace/reports/persisted-report/export/json');
    expect(api.request.mock.calls.some(([path, options]) => path === '/runs/owned/operator-terminal' && JSON.parse(options.body).action === 'control-center')).toBe(true);
});

it('clears previous connectivity after a failed refresh', async () => {
    vi.clearAllMocks();
    api.listRuns.mockResolvedValue({ runs: [{ id: 'owned', program: 'Owned acceptance' }] });
    api.request.mockResolvedValue({ applications: [], history: [], host: { effectiveUid: 1000, transport: 'operator-mcp' } });
    render(<MemoryRouter><ApplicationControlCenter /></MemoryRouter>);
    await screen.findByText(/Owned acceptance/);
    fireEvent.change(screen.getByLabelText('Application run context'), { target: { value: 'owned' } });
    await screen.findByText(/Last authenticated MCP response/);
    api.request.mockRejectedValueOnce(new Error('offline'));
    fireEvent.click(screen.getByRole('button', { name: 'Reconnect / refresh' }));
    await screen.findByRole('alert');
    expect(screen.queryByText(/Last authenticated MCP response/)).not.toBeInTheDocument();
});

it('ignores an older successful refresh after a newer refresh reports a disconnect', async () => {
    vi.clearAllMocks();
    const snapshot = { applications: [], history: [], host: { effectiveUid: 1000, transport: 'operator-mcp' } };
    api.listRuns.mockResolvedValue({ runs: [{ id: 'owned', program: 'Owned acceptance' }] });
    api.request.mockResolvedValueOnce(snapshot);
    render(<MemoryRouter><ApplicationControlCenter /></MemoryRouter>);
    await screen.findByText(/Owned acceptance/);
    fireEvent.change(screen.getByLabelText('Application run context'), { target: { value: 'owned' } });
    await screen.findByText(/Last authenticated MCP response/);
    let resolveOlder!: (value: typeof snapshot) => void;
    api.request.mockReturnValueOnce(new Promise((resolve) => { resolveOlder = resolve; }));
    fireEvent.click(screen.getByRole('button', { name: 'Reconnect / refresh' }));
    api.request.mockRejectedValueOnce(new Error('offline'));
    fireEvent.click(screen.getByRole('button', { name: 'Reconnect / refresh' }));
    await screen.findByRole('alert');
    await act(async () => { resolveOlder(snapshot); });
    expect(screen.getByRole('alert')).toHaveTextContent('Control center unavailable');
    expect(screen.queryByText(/Last authenticated MCP response/)).not.toBeInTheDocument();
});

it('clears the selected old success while a new connection outcome is pending or unavailable', async () => {
    vi.clearAllMocks();
    api.listRuns.mockResolvedValue({ runs: [{ id: 'owned', program: 'Owned acceptance' }] });
    const snapshot = { applications: [{ capabilities: [], configured: true, diagnostic: '', id: 'burp', installed: true, name: 'Burp Suite', path: '/usr/bin/burpsuite' }], history: [] };
    api.request.mockResolvedValue(snapshot);
    render(<MemoryRouter><ApplicationControlCenter /></MemoryRouter>);
    await screen.findByText(/Owned acceptance/);
    fireEvent.change(screen.getByLabelText('Application run context'), { target: { value: 'owned' } });
    await screen.findByRole('button', { name: 'Test Burp Suite connection' });
    api.request.mockResolvedValueOnce({ application: 'burp', sha256: 'old-passed-receipt', status: 'passed', testedAt: 100 });
    fireEvent.click(screen.getByRole('button', { name: 'Test Burp Suite connection' }));
    await screen.findByText(/old-passed-receipt/);
    let rejectCurrent!: (error: Error) => void;
    api.request.mockReturnValueOnce(new Promise((_resolve, reject) => { rejectCurrent = reject; }));
    fireEvent.click(screen.getByRole('button', { name: 'Test Burp Suite connection' }));
    const oldSuccessVisible = screen.queryByText(/Connection receipt/);
    await act(async () => { rejectCurrent(new Error('transport lost')); });
    await screen.findByRole('alert');
    expect(oldSuccessVisible).toBeNull();
    expect(screen.queryByText(/old-passed-receipt/)).not.toBeInTheDocument();
});
