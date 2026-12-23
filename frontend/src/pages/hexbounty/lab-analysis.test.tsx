import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';

import LabAnalysis, { type AssessmentAnalysis } from './lab-analysis';

const analysis: AssessmentAnalysis = {
    dns: [{ activeScopeExpanded: false, kind: 'passive_discovery' }],
    failedOperationIds: [],
    findings: [
        {
            confidence: 'medium',
            disposition: 'needs_review',
            evidenceIds: ['lab-evidence:actual'],
            id: 'finding:owned',
            observation: { kind: 'header_not_observed', name: 'content-security-policy' },
            operationIds: ['actual'],
            severity: 'info',
            vulnerabilityConfirmed: false,
        },
    ],
    recommendations: [],
    replanningSuggested: false,
    services: [],
    technologies: [],
    tls: [],
};
it('shows actual finding evidence and requires a rationale for classification', async () => {
    const review = vi.fn();
    const view = render(
        <LabAnalysis
            analysis={analysis}
            confidence="high"
            onReview={review}
            pending={false}
            rationale=""
            severity="info"
        />,
    );
    expect(screen.getByText('Evidence: lab-evidence:actual')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Mark false positive' })).toBeDisabled();
    view.rerender(
        <LabAnalysis
            analysis={analysis}
            confidence="high"
            onReview={review}
            pending={false}
            rationale="Manual inspection found no vulnerability."
            severity="info"
        />,
    );
    await userEvent.click(screen.getByRole('button', { name: 'Mark false positive' }));
    expect(review).toHaveBeenCalledWith('finding:owned', 'false_positive');
    expect(screen.getByText(/No vulnerability is automatically confirmed/)).toBeInTheDocument();
});
it('does not manufacture analysis while the host is unavailable', () => {
    render(
        <LabAnalysis
            confidence="medium"
            onReview={vi.fn()}
            pending={false}
            rationale=""
            severity="info"
        />,
    );
    expect(screen.getByText(/Structured analysis is unavailable/)).toBeInTheDocument();
    expect(screen.queryByText('finding:owned')).not.toBeInTheDocument();
});
