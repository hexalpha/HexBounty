import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';

import Results, { type WebsiteState } from './website-results';
const api = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock('./hexbounty-api', () => api);
const state: WebsiteState = {
    artifacts: [],
    completion: [
        {
            challengeId: 'parameter-role-v1',
            solution: 'No completion observed.',
            successIndicator: 'not observed',
            verified: false,
        },
    ],
    configuration: { url: 'http://127.0.0.1:9876/', workflow: 'TRAINING' },
    findings: [
        {
            category: 'misconfiguration',
            confidence: 'medium',
            endpoint: 'http://127.0.0.1:9876/',
            evidence: ['http:actual'],
            id: 'finding:owned',
            severitySuggestion: 'info',
            title: 'Header indicator',
            verificationStatus: 'POTENTIAL',
        },
    ],
    importedRequests: 0,
    pages: [],
    requestBudget: { limit: 10, used: 3 },
    requests: [],
    sessionConfigured: false,
    testRegistry: {},
};
it('shows inconclusive attempts and requires staged evidence-based analyst review', async () => {
    api.request.mockResolvedValue({});
    const user = userEvent.setup();
    const refresh = vi.fn().mockResolvedValue(undefined);
    render(
        <Results
            onRefresh={refresh}
            runId="owned"
            state={state}
        />,
    );
    expect(screen.getByText('INCONCLUSIVE — no solved claim')).toBeInTheDocument();
    expect(screen.queryByText('VERIFIED OWNED LAB OBJECTIVE')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'VERIFIED' })).toBeDisabled();
    await user.type(screen.getByLabelText('Website analyst rationale'), 'Analyst inspected the real response.');
    await user.click(screen.getByRole('button', { name: 'UNDER REVIEW' }));
    await waitFor(() =>
        expect(api.request).toHaveBeenCalledWith(
            '/runs/owned/web/findings/review',
            expect.objectContaining({ method: 'POST' }),
        ),
    );
    expect(JSON.parse(api.request.mock.calls.at(-1)![1].body)).toMatchObject({
        negativeEvidenceIds: [],
        positiveEvidenceIds: ['http:actual'],
        status: 'UNDER_REVIEW',
    });
    expect(refresh).toHaveBeenCalled();
});
it('distinguishes verified local objectives and owner-authenticated screenshot evidence', () => {
    render(
        <Results
            onRefresh={async () => {}}
            runId="owned"
            state={{
                ...state,
                artifacts: [{ bytes: 10, id: 'owned-png', sha256: 'hash' }],
                completion: [{ ...state.completion[0]!, verified: true }],
                findings: [],
            }}
        />,
    );
    expect(screen.getByText('VERIFIED OWNED LAB OBJECTIVE')).toBeInTheDocument();
    expect(screen.getByRole('img')).toHaveAttribute('src', '/api/v1/hex/workspace/runs/owned/web/artifacts/owned-png');
    expect(screen.getByRole('link', { name: 'Export sanitized HAR' })).toHaveAttribute(
        'href',
        '/api/v1/hex/workspace/runs/owned/web/har',
    );
});

it('dispatches only selected preauthorized browser action IDs and renders actual progress', async () => {
    api.request
        .mockReset()
        .mockImplementation(async (path: string) => (path.endsWith('/operations') ? { id: 'actual-operation' } : {}));
    const user = userEvent.setup();
    const refresh = vi.fn().mockResolvedValue(undefined);
    render(
        <Results
            executionEnabled
            onRefresh={refresh}
            runId="owned"
            state={{
                ...state,
                browserTimeline: [
                    {
                        dom: { title: 'Actual page title' },
                        id: 'observe',
                        operationId: 'persisted-operation',
                        status: 'complete',
                        type: 'snapshot',
                    },
                ],
                configuration: {
                    ...state.configuration,
                    browser: { actions: [{ id: 'observe', type: 'snapshot' }], enabled: true },
                },
            }}
        />,
    );
    expect(screen.getByText('Actual page title')).toBeInTheDocument();
    expect(screen.getByText(/Interactive target JavaScript is enabled/)).toBeInTheDocument();
    expect(screen.queryByText(/Browser DOM capture is offline/)).not.toBeInTheDocument();
    await user.click(screen.getByRole('checkbox', { name: 'observe (snapshot)' }));
    await user.click(screen.getByRole('button', { name: 'Run selected approved browser actions' }));
    await waitFor(() => expect(refresh).toHaveBeenCalled());
    expect(JSON.parse(api.request.mock.calls[0]![1].body)).toEqual({
        browserActionIds: ['observe'],
        reuseExisting: true,
        tool: 'lab_browser',
    });
    expect(api.request.mock.calls[1]![0]).toBe('/runs/owned/lab/operations/actual-operation/launch');
    expect(api.request.mock.calls.some(([path]) => path.endsWith('/scope'))).toBe(false);
});
