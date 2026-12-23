import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, expect, it, vi } from 'vitest';

import Website from './new-website';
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
    api.createRun.mockReset().mockResolvedValue({ id: 'owned-web' });
    api.request.mockReset().mockResolvedValue({});
});
it('requires initial consent and rejects restricted platforms before creating or authorizing an assessment', async () => {
    const user = userEvent.setup();
    render(
        <MemoryRouter>
            <Website />
        </MemoryRouter>,
    );
    expect(screen.getByRole('button', { name: 'Start website assessment' })).toBeDisabled();
    await user.type(screen.getByLabelText('Website URL'), 'https://portswigger.net/web-security');
    await user.click(screen.getByLabelText('Authorize website assessment'));
    await user.click(screen.getByRole('button', { name: 'Start website assessment' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Restricted platform automation is disabled');
    expect(api.createRun).not.toHaveBeenCalled();
    expect(api.request.mock.calls.map(([path]) => path)).toEqual(['/web/catalogue']);
});
it('binds URL limits and private inputs before autonomous planning without model credential exposure', async () => {
    const user = userEvent.setup();
    render(
        <MemoryRouter>
            <Website />
        </MemoryRouter>,
    );
    await user.type(screen.getByLabelText('Website URL'), 'http://127.0.0.1:9876/');
    await user.selectOptions(screen.getByLabelText('Website operating mode'), 'AUTONOMOUS');
    await user.click(screen.getByText('Optional private session, public CA and sanitized HAR'));
    await user.type(screen.getByLabelText('Private website cookie'), 'owned-session-private');
    await user.click(screen.getByLabelText('Authorize website assessment'));
    await user.click(screen.getByRole('button', { name: 'Start website assessment' }));
    await waitFor(() =>
        expect(api.request).toHaveBeenCalledWith(
            '/runs/owned-web/lab/plan',
            expect.objectContaining({ method: 'POST' }),
        ),
    );
    const scope = JSON.parse(api.request.mock.calls.find(([path]) => path.endsWith('/scope'))![1].body);
    expect(scope).toMatchObject({
        executionMode: 'AUTONOMOUS',
        initialAuthorization: true,
        methods: ['lab_web', 'lab_browser'],
        ports: [9876],
        targetIp: '127.0.0.1',
        webConfig: { captureScreenshot: false, maxPages: 5, maxRequests: 20, url: 'http://127.0.0.1:9876/' },
    });
    const inputs = api.request.mock.calls.find(([path]) => path.endsWith('/web/inputs'))!;
    expect(JSON.parse(inputs[1].body).sessionHeaders.Cookie).toBe('owned-session-private');
    const plan = api.request.mock.calls.find(([path]) => path.endsWith('/plan'))!;
    expect(plan[1].body).not.toContain('owned-session-private');
    expect(api.request.mock.calls.indexOf(inputs)).toBeLessThan(api.request.mock.calls.indexOf(plan));
});
it('manual mode configures the website without starting a model or command', async () => {
    const user = userEvent.setup();
    render(
        <MemoryRouter>
            <Website />
        </MemoryRouter>,
    );
    await user.type(screen.getByLabelText('Website URL'), 'http://127.0.0.1:9876/');
    await user.selectOptions(screen.getByLabelText('Website operating mode'), 'MANUAL');
    await user.click(screen.getByLabelText('Authorize website assessment'));
    await user.click(screen.getByRole('button', { name: 'Start website assessment' }));
    await waitFor(() => expect(api.request.mock.calls.filter(([path]) => path !== '/web/catalogue')).toHaveLength(1));
    expect(api.request.mock.calls.find(([path]) => path !== '/web/catalogue')![0]).toBe('/runs/owned-web/lab/scope');
});
