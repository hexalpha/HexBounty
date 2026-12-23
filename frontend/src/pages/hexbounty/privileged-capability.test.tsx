// @vitest-environment-options {"url":"https://127.0.0.1:8547"}
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
const fake = vi.hoisted(() => ({ available: true, request: vi.fn() }));
vi.mock('./hexbounty-api', () => ({ request: fake.request }));
import PrivilegedCapability from './privileged-capability';
beforeEach(() => {
    sessionStorage.clear();
    fake.request.mockReset();
    fake.available = true;
    fake.request.mockImplementation(async (path: string, init: { body: string }) => {
        const b = JSON.parse(init.body);

        if (path.endsWith('/plan')) {
            return {};
        }

        if (b.operation === 'status') {
            return { available: fake.available, installed: fake.available, process: { executionUid: 65242 } };
        }

        return {
            expiresAt: Date.now() / 1000 + 60,
            fingerprint: 'exact-reviewed-fingerprint',
            id: 'a'.repeat(32),
            status: b.operation === 'approve' ? 'approved' : 'proposed',
        };
    });
});
it('requires separate exact operator approval before asking Heretic to plan the capability', async () => {
    render(
        <PrivilegedCapability
            mode="AUTONOMOUS"
            onRefresh={async () => {}}
            permitted
            runId="owned"
        />,
    );
    await screen.findByText(/non-root UID 65242/);
    expect(fake.request.mock.calls.map(([, o]) => JSON.parse(o.body).operation)).toEqual(['status']);
    fireEvent.click(screen.getByRole('button', { name: 'Review loopback capability' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Approve this one privileged operation' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Ask Heretic to plan approved diagnostic' }));
    await waitFor(() => expect(fake.request.mock.calls.some(([p]) => p === '/runs/owned/lab/plan')).toBe(true));
    const approved = JSON.parse(
        fake.request.mock.calls.find(([, o]) => JSON.parse(o.body).operation === 'approve')?.[1].body,
    );
    expect(approved.parameters).toEqual({
        confirmation: 'approve-loopback-icmp-v1',
        fingerprint: 'exact-reviewed-fingerprint',
        operationId: 'a'.repeat(32),
    });
    const plan = JSON.parse(fake.request.mock.calls.find(([p]) => p.endsWith('/plan'))?.[1].body);
    expect(plan.mode).toBe('automatic');
    expect(plan.maxTasks).toBe(1);
});
it('does not expose an executable capability before installation or scope authorization', async () => {
    fake.available = false;
    render(
        <PrivilegedCapability
            onRefresh={async () => {}}
            permitted={false}
            runId="owned"
        />,
    );
    expect(await screen.findByText(/not installed \/ not checked/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Review loopback capability' })).toBeDisabled();
    expect(fake.request.mock.calls.every(([, o]) => JSON.parse(o.body).operation === 'status')).toBe(true);
});
