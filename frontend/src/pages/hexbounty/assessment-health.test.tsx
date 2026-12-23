import { render, screen } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';

import AssessmentHealth from './assessment-health';
const api = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('./hexbounty-api', () => api);
beforeEach(() => {
    api.request.mockReset();
});
it('uses authenticated ledger counts and verified connection status', async () => {
    api.request.mockResolvedValue({
        authenticatedTLSMCP: true,
        database: 'connected',
        hostAgent: true,
        modelHealth: 'Inference verified per plan',
        queue: { completed: 2, needsReview: 1, queued: 3, running: 1 },
    });
    render(<AssessmentHealth />);
    expect(await screen.findByText('Connected')).toBeInTheDocument();
    expect(screen.getByText('1 running · 1 need review')).toBeInTheDocument();
    expect(screen.getByText('4')).toBeInTheDocument();
});
it('reports unavailable status when the backend fails', async () => {
    api.request.mockRejectedValue(new Error('offline'));
    render(<AssessmentHealth />);
    expect(await screen.findByRole('status')).toHaveTextContent('Assessment health unavailable');
    expect(screen.queryByText('Connected')).not.toBeInTheDocument();
});
