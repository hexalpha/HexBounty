import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, expect, it, vi } from 'vitest';

import NewRun from './new-run';
const api = vi.hoisted(() => ({
    createRun: vi.fn(),
    request: vi.fn(),
    splitScope: (value: string) =>
        value
            .split(/[\n,]+/)
            .map((v) => v.trim())
            .filter(Boolean),
}));
vi.mock('./hexbounty-api', () => api);
beforeEach(() => {
    api.createRun.mockReset().mockResolvedValue({ id: 'created-owned' });
    api.request.mockReset().mockResolvedValue({});
});
it.each(['MANUAL', 'ASSISTED', 'AUTONOMOUS'])(
    'persists %s operator scope and starts only its supported planning workflow',
    async (mode) => {
        const user = userEvent.setup();
        render(
            <MemoryRouter>
                <NewRun />
            </MemoryRouter>,
        );
        await user.type(screen.getByLabelText('Program name'), 'Owned isolated fixture');
        await user.type(screen.getByLabelText('Primary target'), '127.0.0.1');
        await user.type(screen.getByLabelText('Allowed assets'), '127.0.0.1');
        await user.selectOptions(screen.getByLabelText('Operating mode'), mode);
        await user.click(screen.getByRole('checkbox', { name: /I confirm/ }));
        await user.click(screen.getByRole('button', { name: 'Create scoped run' }));
        await waitFor(() =>
            expect(api.request).toHaveBeenCalledWith(
                '/runs/created-owned/lab/scope',
                expect.objectContaining({ method: 'POST' }),
            ),
        );
        const body = JSON.parse(api.request.mock.calls.find(([path]) => path.endsWith('/scope'))![1].body);
        expect(body).toMatchObject({
            executionMode: mode,
            initialAuthorization: true,
            maxOperations: 8,
            methods: ['lab_curl', 'lab_openssl'],
            platform: 'LOCAL_LAB',
            ports: [80, 443],
            targetIp: '127.0.0.1',
        });
        await waitFor(() =>
            expect(api.request.mock.calls.some(([path]) => path.endsWith('/plan'))).toBe(mode !== 'MANUAL'),
        );
    },
);
