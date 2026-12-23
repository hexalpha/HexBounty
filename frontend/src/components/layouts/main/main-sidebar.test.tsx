import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
const network = vi.hoisted(() => ({ call: vi.fn() }));
vi.mock('@/pages/product/api', () => ({
    api: network.call,
    refreshHistory: () => window.dispatchEvent(new Event('hexbounty:history')),
}));
vi.mock('@/providers/version-info-provider', () => ({
    useVersionInfo: () => ({
        isLoading: false,
        versionInfo: {
            build: 'test',
            checkedAt: null,
            current: '2.1.0',
            failedAt: null,
            latest: '2.4.0',
            state: 'update_available',
            strategy: 'preview',
        },
    }),
}));
import { SidebarProvider } from '@/components/ui/sidebar';

import { MainSidebar } from './main-sidebar';

function Probe() {
    const location = useLocation();

    return <p data-slot="origin">{(location.state as null | { from?: string })?.from}</p>;
}

function setup() {
    return render(
        <MemoryRouter initialEntries={['/chat/c1']}>
            <SidebarProvider>
                <MainSidebar />
            </SidebarProvider>
            <Routes>
                <Route
                    element={<Probe />}
                    path="/settings/account"
                />
            </Routes>
        </MemoryRouter>,
    );
}

beforeEach(() => {
    network.call.mockReset();
    network.call.mockImplementation(async (path: string) =>
        path.startsWith('/chat?')
            ? { conversations: [{ id: 'c1', title: 'Document discussion' }] }
            : path === '/runs'
              ? { runs: [{ id: 'r1', program: 'Owned HTTP review', status: 'complete', target: '127.0.0.1' }] }
              : {},
    );
});
describe('HexBounty two-mode navigation', () => {
    it('presents exactly Chat and Work as primary modes', () => {
        setup();
        const nav = screen.getByRole('navigation', { name: 'Primary modes' });
        expect(
            within(nav)
                .getAllByRole('link')
                .map((a) => a.textContent),
        ).toEqual(['Chat', 'Work']);
        expect(screen.getByRole('link', { name: 'Dashboard' })).toHaveAttribute('href', '/dashboard');
    });
    it('loads separate saved conversation and work histories', async () => {
        setup();
        expect(await screen.findByRole('link', { name: 'Document discussion' })).toHaveAttribute('href', '/chat/c1');
        expect(screen.getByRole('link', { name: 'Owned HTTP review' })).toHaveAttribute('href', '/work/r1');
    });
    it('searches conversation contents through the private API', async () => {
        const user = userEvent.setup();
        setup();
        await user.type(screen.getByRole('textbox', { name: 'Search history' }), 'recovery');
        await waitFor(() => expect(network.call).toHaveBeenCalledWith('/chat?q=recovery', expect.anything()));
    });
    it('saves a renamed conversation through the backend', async () => {
        const user = userEvent.setup();
        setup();
        await user.click(await screen.findByRole('button', { name: 'Actions for Document discussion' }));
        await user.click(screen.getByRole('menuitem', { name: 'Rename conversation' }));
        await user.clear(screen.getByRole('textbox', { name: 'Conversation title' }));
        await user.type(screen.getByRole('textbox', { name: 'Conversation title' }), 'New document title');
        await user.click(screen.getByRole('button', { name: 'Save title' }));
        await waitFor(() =>
            expect(network.call).toHaveBeenCalledWith(
                '/chat/c1',
                expect.objectContaining({ body: JSON.stringify({ title: 'New document title' }), method: 'PATCH' }),
            ),
        );
    });
    it('deletes only the selected chat through the private API', async () => {
        const user = userEvent.setup();
        setup();
        await user.click(await screen.findByRole('button', { name: 'Actions for Document discussion' }));
        await user.click(screen.getByRole('menuitem', { name: 'Delete conversation' }));
        await waitFor(() => expect(network.call).toHaveBeenCalledWith('/chat/c1', { method: 'DELETE' }));
        expect(network.call).not.toHaveBeenCalledWith('/runs/r1', expect.anything());
    });
    it('preserves the return origin when opening settings', async () => {
        const user = userEvent.setup();
        setup();
        await user.click(screen.getByRole('link', { name: 'Settings' }));
        expect(screen.getByTestId('origin')).toHaveTextContent('/chat/c1');
    });
    it('keeps expert tools and running version in secondary diagnostics', async () => {
        const user = userEvent.setup();
        setup();
        expect(screen.getByText('Advanced tools & diagnostics').closest('details')).not.toHaveAttribute('open');
        await user.click(screen.getByText('Advanced tools & diagnostics'));
        expect(screen.getByRole('link', { name: 'Tool registry' })).toHaveAttribute('href', '/tools');
        expect(screen.getByRole('link', { name: 'Legacy flows' })).toHaveAttribute('href', '/flows');
        expect(screen.getByRole('button', { name: /HexBounty v2\.1\.0/ })).toBeInTheDocument();
    });
    it('does not retain stale history when a refresh fails', async () => {
        setup();
        await screen.findByRole('link', { name: 'Document discussion' });
        network.call.mockRejectedValue(new Error('Disconnected'));
        window.dispatchEvent(new Event('hexbounty:history'));
        await screen.findByRole('alert');
        expect(screen.queryByRole('link', { name: 'Document discussion' })).not.toBeInTheDocument();
    });
});
