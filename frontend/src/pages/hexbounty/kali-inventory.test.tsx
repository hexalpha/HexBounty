import { fireEvent, render, screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';

import KaliInventory from './kali-inventory';
const api = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('./hexbounty-api', () => api);
it('keeps discovered tools separate from tested integrations and missing executables', async () => {
    api.request.mockResolvedValue({
        categories: ['Web security'],
        discoveredExecutableNames: 20,
        installedKnownSecurityEntries: 3,
        tools: [
            {
                category: 'Web security',
                description: 'SQL tool',
                executionState: 'operator-only',
                installed: true,
                interfaceTypes: ['CLI'],
                name: 'sqlmap',
                path: '/usr/bin/sqlmap',
                privilegeRequirements: 'No elevation',
                profileIds: [],
                validationState: 'discovered_not_tested',
                version: '1.10',
            },
        ],
        total: 1,
        uniqueExecutablePaths: 18,
    });
    render(<KaliInventory />);
    await screen.findByText('sqlmap · INSTALLED');
    expect(screen.getByText(/20 executable names/)).toBeInTheDocument();
    expect(screen.getByText(/discovered_not_tested/)).toBeInTheDocument();
});

it('removes stale tools and counts when a new inventory query fails', async () => {
    vi.clearAllMocks();
    api.request.mockResolvedValueOnce({
        categories: ['Web security'], discoveredExecutableNames: 20, installedKnownSecurityEntries: 3,
        tools: [{ category: 'Web security', description: 'SQL tool', executionState: 'operator-only', installed: true,
            interfaceTypes: ['CLI'], name: 'sqlmap', path: '/usr/bin/sqlmap',
            privilegeRequirements: 'No elevation', profileIds: [], validationState: 'discovered_not_tested',
            version: '1.10' }], total: 1,
        uniqueExecutablePaths: 18,
    });
    render(<KaliInventory />);
    await screen.findByText('sqlmap · INSTALLED');
    api.request.mockRejectedValueOnce(new Error('Host inventory offline'));
    fireEvent.change(screen.getByLabelText('Search actual host tools'), { target: { value: 'nuclei' } });
    await screen.findByRole('alert');
    expect(screen.queryByText('sqlmap · INSTALLED')).not.toBeInTheDocument();
    expect(screen.queryByText(/20 executable names/)).not.toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'Web security' })).toBeInTheDocument();
});
