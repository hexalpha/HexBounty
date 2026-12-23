import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { expect, it, vi } from 'vitest';

import OperatorTerminal from './operator-terminal';
const api = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('./hexbounty-api', () => api);
vi.mock('@/components/shared/terminal/terminal', () => ({
    default: ({ logs }: { logs: string[] }) => <pre>{logs.join('')}</pre>,
}));
it('requires human consent, reconnects actual owner session and sends unique input nonce', async () => {
    const session = {
        cwd: '/private/session',
        exitCode: null,
        id: 'real-session',
        ownerId: 7,
        process: { pid: 123, processGroup: 123 },
        role: 'operator',
        status: 'running',
        terminationReason: null,
    };
    api.request.mockImplementation(async (_path: string, options: { body: string }) => {
        const body = JSON.parse(options.body);

        if (body.action === 'list') {
            return { sessions: [session] };
        }

        if (body.action === 'create') {
            return session;
        }

        if (body.action === 'read') {
            return { output: 'actual host output', session };
        }

        return { accepted: true };
    });
    render(<OperatorTerminal runId="owned-run" />);
    expect(api.request).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Open operator Kali terminal' }));
    expect(screen.getByRole('button', { name: 'New PTY tab' })).toBeDisabled();
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'New PTY tab' }));
    await screen.findByText('actual host output');
    fireEvent.change(screen.getByLabelText('Terminal stdin'), { target: { value: 'whoami' } });
    fireEvent.click(screen.getByRole('button', { name: 'Send Enter' }));
    await waitFor(() =>
        expect(
            api.request.mock.calls.some(([, o]) => {
                const b = JSON.parse(o.body);

                return b.action === 'input' && b.data === 'whoami\n' && typeof b.nonce === 'string';
            }),
        ).toBe(true),
    );
    expect(api.request.mock.calls.every(([p]) => p === '/runs/owned-run/operator-terminal')).toBe(true);
});
