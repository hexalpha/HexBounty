import { act, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
const call = vi.hoisted(() => vi.fn());
vi.mock('./api', () => ({ api: call }));
vi.mock('@/providers/user-provider', () => ({
    useUser: () => ({ authInfo: { user: { name: 'Owned operator' } }, logout: vi.fn() }),
}));
vi.mock('@/components/ui/sidebar', () => ({ SidebarTrigger: () => null }));
import ProductHeader from './product-header';
it('recovers the visible MCP indicator after an initial transient failure', async () => {
    let checks = 0;
    call.mockImplementation(async (path: string) => {
        if (path === '/chat/models') {
            return { models: [{ default: true, name: 'Local model' }] };
        }

        if (++checks === 1) {
            throw Error('Temporary MCP outage');
        }

        return { tools: [] };
    });
    render(
        <MemoryRouter initialEntries={['/chat']}>
            <ProductHeader />
        </MemoryRouter>,
    );
    expect(await screen.findByText(/MCP \/ Kali · Unavailable/)).toBeInTheDocument();
    await act(async () => {
        window.dispatchEvent(new Event('focus'));
    });
    expect(await screen.findByText(/MCP \/ Kali · Connected/)).toBeInTheDocument();
});
