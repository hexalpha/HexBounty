// @vitest-environment-options {"url":"https://127.0.0.1:8547"}
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
const fake = vi.hoisted(() => ({ rejectInput: false, request: vi.fn(), status: 'running' }));
vi.mock('./hexbounty-api', () => ({ request: fake.request }));
vi.mock('@/components/shared/terminal/terminal', () => ({
    default: ({ logs, onData }: { logs: string[]; onData: (data: string) => void }) => (
        <div>
            <pre>{logs.join('')}</pre>
            <button onClick={() => onData('OWNED_INPUT\r')}>Fixture keyboard</button>
        </div>
    ),
}));
import NativeTerminal from './native-terminal';
beforeEach(() => {
    fake.request.mockReset();
    fake.status = 'running';
    fake.rejectInput = false;
    fake.request.mockImplementation(async (_path: string, init: { body: string }) => {
        const b = JSON.parse(init.body),
            session = {
                executionUid: 1000,
                exitCode: fake.status === 'running' ? null : 0,
                id: 'owned-native',
                inputHidden: false,
                process: { pid: 123 },
                status: fake.status,
            };

        if (b.operation === 'status') {
            return { executionUid: 1000, noNewPrivileges: 0 };
        }

        if (b.operation === 'list') {
            return { sessions: [session] };
        }

        if (b.operation === 'create') {
            return session;
        }

        if (b.operation === 'read') {
            return {
                gap: false,
                offset: 17,
                outputBase64: b.offset ? '' : btoa('REAL_OWNED_OUTPUT'),
                session,
                transcriptUnavailable: false,
            };
        }

        if (b.operation === 'input' && fake.rejectInput) {
            throw Error('Disconnected');
        }

        if (b.operation === 'report') {
            return { id: 'metadata-report' };
        }

        return { accepted: true };
    });
});

async function open() {
    render(<NativeTerminal runId="owned-run" />);
    fireEvent.click(screen.getByRole('button', { name: 'Open native host terminal' }));
    await screen.findByText(/OS UID 1000/);
}

it('requires native consent and sends xterm keyboard data only through the human route', async () => {
    await open();
    expect(screen.getByRole('button', { name: 'New native tab' })).toBeDisabled();
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.change(screen.getByRole('combobox', { name: 'Native shell' }), { target: { value: 'zsh' } });
    fireEvent.click(screen.getByRole('button', { name: 'New native tab' }));
    await screen.findByText('REAL_OWNED_OUTPUT');
    fireEvent.click(screen.getByRole('button', { name: 'Fixture keyboard' }));
    await waitFor(() =>
        expect(
            fake.request.mock.calls.some(([, o]) => {
                const b = JSON.parse(o.body);

                return b.action === 'native' && b.operation === 'input' && b.data === 'OWNED_INPUT\r' && b.nonce;
            }),
        ).toBe(true),
    );
    expect(fake.request.mock.calls.every(([path]) => path === '/runs/owned-run/operator-terminal')).toBe(true);
    expect(fake.request.mock.calls.some(([, o]) => JSON.parse(o.body).operation === 'report')).toBe(false);
});
it('never retries uncertain interactive input', async () => {
    fake.rejectInput = true;
    await open();
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'New native tab' }));
    await screen.findByText('REAL_OWNED_OUTPUT');
    fireEvent.click(screen.getByRole('button', { name: 'Fixture keyboard' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('not retried');
    expect(fake.request.mock.calls.filter(([, o]) => JSON.parse(o.body).operation === 'input')).toHaveLength(1);
});
it('saves session metadata explicitly without sending transcript contents', async () => {
    fake.status = 'complete';
    await open();
    fireEvent.click(screen.getByRole('tab'));
    await screen.findByText('REAL_OWNED_OUTPUT');
    fireEvent.click(screen.getByRole('button', { name: 'Save session metadata report' }));
    await screen.findByRole('link', { name: 'Open native session metadata report' });
    const call = fake.request.mock.calls.find(([, o]) => JSON.parse(o.body).operation === 'report');
    expect(JSON.parse(call?.[1].body)).toEqual({
        action: 'native',
        consent: true,
        operation: 'report',
        sessionId: 'owned-native',
    });
});
