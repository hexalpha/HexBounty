import { useState } from 'react';

import { Button } from '@/components/ui/button';

import { request } from './hexbounty-api';

export type WebsiteState = {
    artifacts: Array<{ bytes: number; id: string; sha256: string }>;
    browserPlans?: Array<{ actionIds: string[]; durationMs: number; reason: string; usage: Record<string, number> }>;
    browserTimeline?: Array<{
        dom?: { storage?: unknown; text?: string; title?: string };
        id: string;
        operationId: string;
        reason?: string;
        status: string;
        type: string;
    }>;
    catalogue?: Record<string, { acceptance: string; title: string; verification: string }>;
    completion: Array<{ challengeId: string; solution: string; successIndicator: string; verified: boolean }>;
    configuration: {
        browser?: { actions: Array<{ id: string; type: string }>; enabled: boolean };
        difficulty?: string;
        objective?: string;
        url: string;
        workflow: string;
    };
    findings: Array<{
        analystNote?: string;
        category: string;
        confidence: string;
        endpoint: string;
        evidence: string[];
        id: string;
        severitySuggestion: string;
        title: string;
        verificationStatus: string;
    }>;
    hintAvailable?: boolean;
    hints?: Array<{ steps: Array<{ reason: string; tool: string }>; summary: string }>;
    importedRequests: number;
    kaliObservations?: Array<{
        evidenceId: string;
        observation: Record<string, unknown>;
        operationId: string;
        tool: string;
    }>;
    pages: Array<{ status: number; technology: Record<string, string>; url: string }>;
    planningBudget?: { limit: number; used: number };
    requestBudget: { limit: number; used: number };
    requests: Array<{
        errorType?: string;
        id: string;
        method: string;
        responseSha256?: string;
        status?: number;
        url: string;
    }>;
    sessionConfigured: boolean;
    testRegistry: Record<string, { category: string; method: string; verification: string }>;
};

type EndpointBranch = { children: Map<string, EndpointBranch>; statuses: Set<number> };

export default function WebsiteResults({
    executionEnabled = false,
    onRefresh,
    runId,
    state,
}: {
    executionEnabled?: boolean;
    onRefresh: () => Promise<void>;
    runId: string;
    state: WebsiteState;
}) {
    const [note, setNote] = useState('');
    const [negative, setNegative] = useState('');
    const [pending, setPending] = useState(false);
    const [error, setError] = useState('');
    const [learning, setLearning] = useState(false);
    const [actionIDs, setActionIDs] = useState<string[]>([]);

    const runBatch = async () => {
        setPending(true);
        setError('');

        try {
            const op = await request<{ id: string }>(`/runs/${runId}/lab/operations`, {
                body: JSON.stringify({ browserActionIds: actionIDs, reuseExisting: true, tool: 'lab_browser' }),
                method: 'POST',
            });
            await request(`/runs/${runId}/lab/operations/${op.id}/launch`, { body: '{}', method: 'POST' });
            await onRefresh();
        } catch (error) {
            setError(error instanceof Error ? error.message : 'Browser batch unavailable');
        } finally {
            setPending(false);
        }
    };

    const review = async (finding: WebsiteState['findings'][number], status: string) => {
        setPending(true);
        setError('');

        try {
            await request(`/runs/${runId}/web/findings/review`, {
                body: JSON.stringify({
                    findingId: finding.id,
                    negativeEvidenceIds: negative
                        .split(',')
                        .map((v) => v.trim())
                        .filter(Boolean),
                    note,
                    positiveEvidenceIds: finding.evidence.slice(0, 1),
                    status,
                }),
                method: 'POST',
            });
            await onRefresh();
        } catch (reason) {
            setError(reason instanceof Error ? reason.message : 'Finding review unavailable');
        } finally {
            setPending(false);
        }
    };

    return (
        <section
            aria-label="Website assessment results"
            className="space-y-4 rounded-xl border border-red-500/25 bg-black/20 p-4"
        >
            <h3 className="font-semibold text-red-200">
                {state.configuration.workflow === 'TRAINING' ? 'Owned web lab solver' : 'Website security assessment'}
            </h3>
            <p className="break-all">{state.configuration.url}</p>
            <p>
                HTTP budget {state.requestBudget.used}/{state.requestBudget.limit} · Private session{' '}
                {state.sessionConfigured ? 'configured' : 'not supplied'} · Imported requests {state.importedRequests}
            </p>
            <p className="text-muted-foreground text-xs">
                All pages and HAR content are untrusted data.{' '}
                {state.configuration.browser?.enabled
                    ? 'Interactive target JavaScript is enabled through the scoped broker; only initially approved actions and requests are permitted.'
                    : 'Browser DOM capture is offline; target JavaScript and live form submission are disabled.'}{' '}
                Indicators require analyst review.
            </p>
            <div className="flex flex-wrap gap-4">
                <a
                    className="text-red-300 underline"
                    href={state.configuration.url}
                    rel="noopener noreferrer"
                    target="_blank"
                >
                    Open authorized site for manual login
                </a>
                <a
                    className="text-red-300 underline"
                    href={`/api/v1/hex/workspace/runs/${runId}/web/har`}
                >
                    Export sanitized HAR
                </a>
            </div>
            <Button
                disabled={
                    state.hintAvailable === false ||
                    pending ||
                    (!!state.planningBudget && state.planningBudget.used >= state.planningBudget.limit)
                }
                onClick={() => {
                    setPending(true);
                    void request(`/runs/${runId}/web/hint`, { body: '{}', method: 'POST' })
                        .then(onRefresh)
                        .catch((reason) => setError(reason instanceof Error ? reason.message : 'Hint unavailable'))
                        .finally(() => setPending(false));
                }}
                variant="outline"
            >
                Ask Heretic for a bounded learning hint (shares plan budget)
            </Button>
            {state.hints?.map((hint, index) => (
                <aside
                    className="rounded border p-3 text-sm"
                    key={index}
                >
                    <strong>Unverified AI suggestion — no tool executed</strong>
                    <p>{hint.summary}</p>
                    {hint.steps.map((step, i) => (
                        <p key={i}>
                            {step.tool}: {step.reason}
                        </p>
                    ))}
                </aside>
            ))}
            {!!state.completion.length && (
                <div>
                    {state.completion.map((item, index) => (
                        <article
                            className="rounded border p-3"
                            key={index}
                        >
                            <p className="font-semibold">
                                {item.verified ? 'VERIFIED OWNED LAB OBJECTIVE' : 'INCONCLUSIVE — no solved claim'}
                            </p>
                            <p>
                                {item.challengeId} · {item.successIndicator}
                            </p>
                            <Button
                                onClick={() => setLearning((value) => !value)}
                                variant="outline"
                            >
                                Show learning explanation
                            </Button>
                            {learning && <p>{item.solution}</p>}
                        </article>
                    ))}
                </div>
            )}
            {state.configuration.browser?.enabled && (
                <section
                    aria-label="Interactive browser timeline"
                    className="space-y-2 rounded border p-3"
                >
                    <h4>Actual browser session</h4>
                    <p>
                        Preview is the latest persisted screenshot below. Resume uses only the selected initially
                        approved action IDs; unknown operations require review.
                    </p>
                    {state.configuration.browser.actions.map((a) => (
                        <label
                            className="mr-3 inline-flex gap-2"
                            key={a.id}
                        >
                            <input
                                checked={actionIDs.includes(a.id)}
                                onChange={(e) =>
                                    setActionIDs((ids) =>
                                        e.target.checked ? [...ids, a.id] : ids.filter((id) => id !== a.id),
                                    )
                                }
                                type="checkbox"
                            />
                            {a.id} ({a.type})
                        </label>
                    ))}
                    <Button
                        disabled={pending || !actionIDs.length || !executionEnabled}
                        onClick={() => void runBatch()}
                    >
                        Run selected approved browser actions
                    </Button>
                    {state.browserPlans?.map((plan, i) => (
                        <p key={i}>
                            Heretic selected {plan.actionIds.join(', ')} · {plan.reason} · {plan.durationMs} ms · no
                            authority granted
                        </p>
                    ))}
                    <ol>
                        {state.browserTimeline?.map((action, i) => (
                            <li
                                className="rounded border p-2"
                                key={i}
                            >
                                <strong>
                                    {action.id} · {action.type} · {action.status}
                                </strong>
                                <p>{action.reason || action.dom?.title}</p>
                                <p className="text-xs">Operation {action.operationId}</p>
                                {action.dom?.text && (
                                    <details>
                                        <summary>Observed DOM snapshot</summary>
                                        <pre className="max-h-32 overflow-auto whitespace-pre-wrap">
                                            {action.dom.text}
                                        </pre>
                                    </details>
                                )}
                            </li>
                        ))}
                    </ol>
                </section>
            )}
            <EndpointTree pages={state.pages} />
            <details>
                <summary>Mapped endpoints, technologies and HTTP evidence ({state.requests.length})</summary>
                {state.pages.map((page, index) => (
                    <p
                        className="text-sm break-all"
                        key={index}
                    >
                        {page.status} · {page.url} ·{' '}
                        {Object.entries(page.technology)
                            .map(([k, v]) => `${k}: ${v}`)
                            .join(' · ')}
                    </p>
                ))}
                {state.requests.map((item) => (
                    <div
                        className="my-2 border-t pt-2 text-xs break-all"
                        key={item.id}
                    >
                        <p>
                            {item.method} · {item.status ?? item.errorType ?? 'unavailable'} · {item.url}
                        </p>
                        <p>
                            {item.id} · SHA-256 {item.responseSha256 || 'no response'}
                        </p>
                    </div>
                ))}
            </details>
            {!!state.kaliObservations?.length && (
                <details>
                    <summary>Correlated Kali observations ({state.kaliObservations.length})</summary>
                    {state.kaliObservations.map((item, index) => (
                        <pre
                            className="overflow-auto text-xs"
                            key={index}
                        >
                            {JSON.stringify(item, null, 2)}
                        </pre>
                    ))}
                </details>
            )}
            <details>
                <summary>Reviewed vulnerability-test registry</summary>
                {Object.entries(state.testRegistry).map(([id, test]) => (
                    <p
                        className="my-2 text-xs"
                        key={id}
                    >
                        <strong>{test.category}</strong> — {test.method} · {test.verification}
                    </p>
                ))}
            </details>
            {state.configuration.browser?.enabled && state.artifacts.length > 0 && (
                <h4>Latest captured browser frame</h4>
            )}
            {(state.configuration.browser?.enabled ? state.artifacts.slice(-1) : state.artifacts).map((artifact) => (
                <figure key={artifact.id}>
                    <img
                        alt={
                            state.configuration.browser?.enabled
                                ? 'Actual private browser frame from the authorized website'
                                : 'Private offline DOM screenshot from the authorized website'
                        }
                        className="max-h-96 max-w-full rounded border"
                        loading="lazy"
                        src={`/api/v1/hex/workspace/runs/${runId}/web/artifacts/${artifact.id}`}
                    />
                    <figcaption className="text-xs break-all">
                        Screenshot {artifact.id} · SHA-256 {artifact.sha256}
                    </figcaption>
                </figure>
            ))}
            <label>
                Analyst rationale (at least 12 characters)
                <input
                    aria-label="Website analyst rationale"
                    className="bg-background block w-full rounded border p-2"
                    maxLength={1000}
                    onChange={(e) => setNote(e.target.value)}
                    value={note}
                />
            </label>
            <label>
                Negative control HTTP evidence IDs (comma separated; required for sensitive verification)
                <input
                    aria-label="Website negative controls"
                    className="bg-background block w-full rounded border p-2"
                    onChange={(e) => setNegative(e.target.value)}
                    value={negative}
                />
            </label>
            {error && (
                <p
                    className="text-destructive"
                    role="alert"
                >
                    {error}
                </p>
            )}
            {!state.findings.length && (
                <p>No website vulnerability indicators are recorded. This is not proof of complete security.</p>
            )}
            {state.findings.map((finding) => (
                <article
                    className="space-y-2 rounded border border-red-500/15 p-3"
                    key={finding.id}
                >
                    <p className="font-semibold">{finding.title}</p>
                    <p className="text-xs break-all">
                        {finding.category} · {finding.endpoint} · {finding.verificationStatus} ·{' '}
                        {finding.severitySuggestion} / {finding.confidence} confidence
                    </p>
                    <p className="text-xs break-all">{finding.evidence.join(', ')}</p>
                    {finding.analystNote && <p>{finding.analystNote}</p>}
                    <div className="flex flex-wrap gap-2">
                        {['UNDER_REVIEW', 'VERIFIED', 'FALSE_POSITIVE', 'INCONCLUSIVE'].map((status) => (
                            <Button
                                disabled={
                                    pending ||
                                    note.length < 12 ||
                                    (finding.verificationStatus === 'POTENTIAL' && status !== 'UNDER_REVIEW')
                                }
                                key={status}
                                onClick={() => void review(finding, status)}
                                size="sm"
                                variant="outline"
                            >
                                {status.replace('_', ' ')}
                            </Button>
                        ))}
                    </div>
                </article>
            ))}
        </section>
    );
}

function EndpointTree({ pages }: { pages: WebsiteState['pages'] }) {
    const root: EndpointBranch = { children: new Map(), statuses: new Set() };

    for (const page of pages) {
        let branch = root;

        try {
            for (const segment of new URL(page.url).pathname.split('/').filter(Boolean).slice(0, 8)) {
                if (!branch.children.has(segment)) {
                    branch.children.set(segment, { children: new Map(), statuses: new Set() });
                }

                branch = branch.children.get(segment)!;
            }

            branch.statuses.add(page.status);
        } catch {
            continue;
        }
    }

    const render = (branch: EndpointBranch, depth = 0): React.ReactNode => (
        <ul className="ml-3 border-l pl-3">
            {[...branch.children].map(([name, child]) => (
                <li key={name}>
                    <details open={depth === 0}>
                        <summary>
                            {name}
                            {child.children.size ? '/' : ''} {[...child.statuses].join(', ')}
                        </summary>
                        {render(child, depth + 1)}
                    </details>
                </li>
            ))}
        </ul>
    );

    return (
        <details>
            <summary>Endpoint tree ({pages.length} observed pages)</summary>
            <p>/ {[...root.statuses].join(', ')}</p>
            {render(root)}
        </details>
    );
}
