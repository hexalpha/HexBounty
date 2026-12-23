import {
    Activity,
    CheckCircle2,
    ChevronRight,
    CircleDot,
    LoaderCircle,
    Pause,
    Play,
    RefreshCw,
    Shield,
    Square,
    Terminal,
} from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { Link, useLocation, useParams } from 'react-router-dom';

import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { type ApiEvent, type ApiRun, listEvents, openRunStream } from '@/pages/hexbounty/hexbounty-api';
import LabPanel, { type LabState } from '@/pages/hexbounty/lab-panel';
import NativeTerminal from '@/pages/hexbounty/native-terminal';
import OperatorTerminal from '@/pages/hexbounty/operator-terminal';
import PrivilegedCapability from '@/pages/hexbounty/privileged-capability';
import WebsiteResults from '@/pages/hexbounty/website-results';

import { api, API, refreshHistory } from './api';
import WorkConversation, { type WorkThread } from './work-conversation';
type Operation = {
    cancelRequested?: boolean;
    argv: string[];
    evidenceIntegrityValid?: boolean;
    fingerprint: string;
    id: string;
    processReceipt?: { pid: number };
    result?: {
        brokerUid?: number;
        clientUid?: number;
        durationMs?: number;
        effectiveUid?: number;
        evidenceChecksum?: string;
        evidenceId?: string;
        exitCode?: number;
        privilegeCategory?: string;
        stderr?: string;
        stdout?: string;
        workerUid?: number;
    };
    scopeId?: string;
    status: string;
    tool: string;
    verified?: boolean;
};
type Research = {
    id: string;
    research: {
        applicability: string;
        data: {
            vulnerabilities?: Array<{
                cve: {
                    configurations?: unknown;
                    descriptions?: Array<{ lang: string; value: string }>;
                    id: string;
                    references?: Array<{ url: string }>;
                };
            }>;
        };
        query: string;
        source: string;
    };
    sha256: string;
};
type State = Omit<LabState, 'operations'> & {
    latestReportId?: string;
    operations: Operation[];
};
type WorkSettings = {
    intensity: string;
    objective: string;
    targetType: string;
};

export default function WorkSession() {
    const { runId = '' } = useParams();

    return (
        <WorkSessionBody
            key={runId}
            runId={runId}
        />
    );
}

function WorkSessionBody({ runId }: { runId: string }) {
    const location = useLocation();
    const [run, setRun] = useState<ApiRun>();
    const [state, setState] = useState<State>();
    const [settings, setSettings] = useState<WorkSettings>();
    const [thread, setThread] = useState<WorkThread>();
    const [details, setDetails] = useState(false);
    const [detailSection, setDetailSection] = useState('');
    const [researchSource, setResearchSource] = useState('nvd');
    const [dismissedApproval, setDismissedApproval] = useState<string>();
    const [approvalError, setApprovalError] = useState('');
    const [events, setEvents] = useState<ApiEvent[]>([]);
    const [error, setError] = useState((location.state as null | { setupError?: string })?.setupError?.replace('target is outside the declared scope','Target setup did not finish. Confirm the target below to retry.') || '');
    const [busy, setBusy] = useState('');
    const [cancelling, setCancelling] = useState('');
    const [selected, setSelected] = useState<Operation>();
    const [connected, setConnected] = useState(false);
    const [now, setNow] = useState(Date.now);
    const [lastSync, setLastSync] = useState<number>();
    const [tool, setTool] = useState('lab_web');
    const [query, setQuery] = useState('');
    const [research, setResearch] = useState<Research[]>([]);
    const refresh = useRef<() => Promise<void>>(async () => undefined);
    useEffect(() => {
        const controller = new AbortController();
        let inflight = false;

        const load = async () => {
            if (inflight || controller.signal.aborted) {
                return;
            }

            inflight = true;

            try {
                const [r, s, w, t] = await Promise.all([
                    api<ApiRun>(`/runs/${runId}`, {
                        signal: controller.signal,
                    }),
                    api<State>(`/runs/${runId}/lab`, {
                        signal: controller.signal,
                    }),
                    api<WorkSettings>(`/runs/${runId}/work`, {
                        signal: controller.signal,
                    }),
                    api<WorkThread>(`/runs/${runId}/work/thread`, { signal: controller.signal }).catch(() => undefined),
                ]);

                if (!controller.signal.aborted) {
                    setRun(r);
                    setThread(t?.session ? t : undefined);
                    setState(s);
                    setLastSync(Date.now());
                    setTool((selected) => {
                        const allowed = s.capabilities.filter((c) => c.available && c.scopePermitted === true);

                        return allowed.some((c) => c.name === selected) ? selected : allowed[0]?.name || '';
                    });
                    setSettings(w);
                }
            } catch (reason) {
                if (!controller.signal.aborted) {
                    setError((reason as Error).message);
                }
            } finally {
                inflight = false;
            }
        };

        refresh.current = load;
        void load();
        void listEvents(runId, controller.signal)
            .then((r) => {
                if (!controller.signal.aborted) {
                    setEvents((current) =>
                        [...r.events, ...current.filter((e) => !r.events.some((a) => a.sequence === e.sequence))].sort(
                            (a, b) => a.sequence - b.sequence,
                        ),
                    );
                }
            })
            .catch(() => undefined);
        void api<{ items: Research[] }>(`/runs/${runId}/research`, {
            signal: controller.signal,
        })
            .then((r) => {
                if (!controller.signal.aborted) {
                    setResearch(r.items);
                }
            })
            .catch(() => undefined);
        const source = openRunStream(runId, (event) => {
            setEvents((current) =>
                current.some((e) => e.sequence === event.sequence) ? current : [...current, event],
            );
            void load();
        });
        source.onopen = () => setConnected(true);
        source.onerror = () => setConnected(false);
        const timer = window.setInterval(() => {
            setNow(Date.now());
            void load();
        }, 2000);

        return () => {
            controller.abort();
            source.close();
            window.clearInterval(timer);
        };
    }, [runId]);

    const act = async (path: string, body: unknown, label: string) => {
        setBusy(label);
        setError('');

        try {
            await api(`/runs/${runId}/lab${path}`, {
                body: JSON.stringify(body),
                method: 'POST',
            });
            await refresh.current();
            refreshHistory();
        } catch (reason) {
            setError((reason as Error).message);
        } finally {
            setBusy('');
        }
    };

    const cancelOperation = async (id: string) => {
        setCancelling(id);
        setError('');

        try {
            await api(`/runs/${runId}/lab/operations/${id}/cancel`, { body: '{}', method: 'POST' });
            await refresh.current();
        } catch (reason) {
            setError((reason as Error).message);
        } finally {
            setCancelling('');
        }
    };

    const automation = state?.automation;
    const completed =
        state?.operations.filter((op) =>
            ['cancelled', 'complete', 'failed', 'interrupted', 'timeout'].includes(op.status),
        ).length || 0;
    const count = state?.operations.length || 0;
    const plan = state?.plans.at(-1);
    const live = ['paused', 'stopped'].includes(thread?.session.status || '')
        ? thread!.session.status
        : state?.plans.some((p) => p.status === 'running')
          ? 'planning'
          : plan?.status === 'failed' || plan?.data.proposalError
            ? 'blocked'
            : automation?.status === 'complete' && state?.coverage?.pending ? 'Coverage incomplete' : automation?.status === 'complete' && state?.coverage?.phases.some((phase) => phase.status === 'needs_review') ? 'Checks need review' : automation?.status || run?.status || 'Connecting';

    const observe = async (op: Operation) => {
        setSelected(op);

        try {
            setSelected(await api<Operation>(`/runs/${runId}/lab/operations/${op.id}`));
        } catch (reason) {
            setError((reason as Error).message);
        }
    };

    const search = async () => {
        setBusy('Researching');
        setError('');

        try {
            const value = await api<Research>(`/runs/${runId}/research`, {
                body: JSON.stringify({ query, source: researchSource }),
                method: 'POST',
            });
            setResearch((current) => [value, ...current]);
        } catch (reason) {
            setError((reason as Error).message);
        } finally {
            setBusy('');
        }
    };

    const control = async (action: string) => {
        if (!thread?.session.status || action === 'approve_plan') {
            return act(
                '/assessment',
                { action, fingerprint: automation?.planFingerprint, planId: automation?.planId },
                action,
            );
        }

        setBusy(action);
        setError('');

        try {
            await api(`/runs/${runId}/work/agent`, {
                body: JSON.stringify({ action: action === 'cancel' ? 'stop' : action, nonce: crypto.randomUUID() }),
                method: 'POST',
            });
            await refresh.current();
        } catch (e) {
            setError((e as Error).message);
        } finally {
            setBusy('');
        }
    };

    const planWork = () =>
        act(
            '/plan',
            {
                dependencyMode: 'model',
                maxTasks: 2,
                mode: state?.scope?.executionMode === 'AUTONOMOUS' ? 'automatic' : 'semi-automatic',
                objective: (settings?.objective || run?.notes || 'Inspect the authorized application').slice(0, 500),
            },
            'Planning',
        );

    const scope = state?.scope;
    const planPending = automation?.status === 'awaiting_plan_approval' && Boolean(automation.planId && automation.planFingerprint);
    const manualRequest = scope?.executionMode === 'MANUAL'
        ? state?.operations.find((op) => op.status === 'proposed' && op.scopeId === scope.scopeId && op.fingerprint)
        : undefined;
    const permissionRequest = ['stopped', 'cancelled'].includes(live) || (scope?.expiresAt && scope.expiresAt * 1000 <= now) ? undefined : planPending ? 'plan:' + automation?.planFingerprint
        : manualRequest ? 'command:' + manualRequest.id + ':' + manualRequest.fingerprint
        : thread?.session.status === 'awaiting_capability' ? 'capability:' + thread.session.scopeId : undefined;
    const approvalOpen = !!permissionRequest && permissionRequest !== dismissedApproval;
    const planCommands = (automation?.steps || []).flatMap((step) => {
        const op = state?.operations.find((item) => item.id === step.id && item.fingerprint === step.fingerprint && item.scopeId === scope?.scopeId);
        return op ? [op] : [];
    });
    const canApprovePlan = planCommands.length > 0 && planCommands.length === automation?.steps?.length;

    const approveRequest = async () => {
        if (busy || (planPending ? !canApprovePlan : !manualRequest)) return;
        setBusy('Approving');
        setApprovalError('');
        try {
            if (planPending) {
                await api(`/runs/${runId}/lab/assessment`, {
                    method: 'POST',
                    body: JSON.stringify({ action: 'approve_plan', planId: automation?.planId, fingerprint: automation?.planFingerprint }),
                });
            } else if (manualRequest) {
                await api(`/runs/${runId}/lab/operations/${manualRequest.id}/approve`, {
                    method: 'POST',
                    body: JSON.stringify({ fingerprint: manualRequest.fingerprint }),
                });
            }
            setDismissedApproval(permissionRequest);
            await refresh.current();
        } catch (reason) {
            setApprovalError((reason as Error).message);
        } finally {
            setBusy('');
        }
    };

    return (
        <div
            className="mx-auto flex min-h-0 w-full max-w-4xl flex-1 flex-col px-4 pt-4 sm:px-7"
            data-testid="work-session"
        >
            <div className="mb-3 flex shrink-0 flex-wrap items-center justify-between gap-3">
                <div className="min-w-0">
                    <div className="flex items-center gap-2">
                        <Shield className="size-5 text-red-400" />
                        <h1 className="truncate text-xl font-semibold">{run?.program || 'Opening saved work…'}</h1>
                    </div>
                    <p className="mt-2 flex flex-wrap gap-3 text-xs text-slate-500">
                        <span className="text-slate-300">{run?.target}</span>
                        <span>{state?.scope?.executionMode === 'AUTONOMOUS' ? 'Fully auto' : state?.scope?.executionMode === 'ASSISTED' ? 'Semi-auto' : 'Manual'}</span>
                    </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                    {(automation?.status === 'running' ||
                        (thread?.session.status === 'running' && live === 'planning')) && (
                        <Button
                            disabled={!!busy}
                            onClick={() => void control('pause')}
                            size="sm"
                            variant="outline"
                        >
                            <Pause className="size-3" />
                            Pause after active tools
                        </Button>
                    )}
                    {(automation?.status === 'paused' || thread?.session.status === 'paused') && (
                        <Button
                            disabled={!!busy}
                            onClick={() => void control('resume')}
                            size="sm"
                        >
                            <Play className="size-3" />
                            Resume
                        </Button>
                    )}
                    {((thread?.session.status === 'running' && !['complete', 'Coverage incomplete', 'Checks need review'].includes(live)) ||
                        thread?.session.status === 'awaiting_capability' ||
                        thread?.session.status === 'paused' ||
                        (automation &&
                            ['awaiting_plan_approval', 'paused', 'running'].includes(automation.status))) && (
                        <Button
                            disabled={!!busy}
                            onClick={() => void control('cancel')}
                            size="sm"
                            variant="outline"
                        >
                            <Square className="size-3" />
                            Stop
                        </Button>
                    )}
                    {permissionRequest && <Button size="sm" onClick={() => { setApprovalError(''); setDismissedApproval(undefined); }}>Review approval</Button>}
                </div>
            </div>
            {error && (
                <p
                    className="mb-4 rounded-xl border border-red-500/20 bg-red-500/5 p-3 text-sm text-red-200"
                    role="alert"
                >
                    {error}
                </p>
            )}
            {run && state && !state.scope && (
                <div className="mb-4 rounded-xl border border-white/10 p-4 text-sm">
                    <p>Confirm this target to prepare the task and start the model.</p>
                    <Link className="mt-2 inline-block text-red-300" to={`/work?target=${encodeURIComponent(run.target)}&mode=${run.autonomyMode === 'MANUAL' ? 'MANUAL' : run.autonomyMode === 'SEMI_AUTOMATIC' ? 'ASSISTED' : 'AUTOMATIC'}`}>
                        Set up this target
                    </Link>
                </div>
            )}
            <WorkConversation
                events={events}
                lastSync={lastSync}
                now={now}
                objective={settings?.objective || run?.notes || 'Opening your task…'}
                onDetails={(section) => {
                    setDetailSection(section);
                    setDetails(true);
                }}
                canStart={Boolean(scope)}
                onRefresh={() => refresh.current()}
                operations={state?.operations || []}
                reportId={state?.latestReportId}
                runId={runId}
                status={permissionRequest && !['stopped', 'cancelled', 'paused'].includes(live) ? 'awaiting_plan_approval' : live}
                thread={thread}
            />
            <Dialog open={approvalOpen} onOpenChange={(open) => {
                if (!open && !busy) setDismissedApproval(permissionRequest);
            }}>
                <DialogContent className="max-h-[85vh] overflow-y-auto">
                    <DialogTitle>Permission requested</DialogTitle>
                    <DialogDescription>{run?.target} · {planPending ? 'Review the exact commands in this plan.' : manualRequest ? 'Approve this command. You can launch it separately in Details.' : 'A separate permission grant is required.'}</DialogDescription>
                    {planPending && !canApprovePlan && <p className="text-sm">Waiting for the exact command previews.</p>}
                    {(planPending ? planCommands : manualRequest ? [manualRequest] : []).map((op) => (
                        <div key={op.id}><p className="text-sm">{op.tool}</p><pre className="whitespace-pre-wrap break-all rounded bg-muted p-3 text-xs">{op.argv.join(' ')}</pre></div>
                    ))}
                    {approvalError && <p role="alert" className="text-sm text-red-300">{approvalError}</p>}
                    <DialogFooter>
                        <Button variant="outline" disabled={!!busy} onClick={() => setDismissedApproval(permissionRequest)}>Later</Button>
                        {planPending || manualRequest
                            ? <Button disabled={!!busy || (planPending && !canApprovePlan)} onClick={() => void approveRequest()}>{planPending ? 'Approve plan' : 'Approve command'}</Button>
                            : <Button onClick={() => { setDismissedApproval(permissionRequest); setDetailSection('permissions'); setDetails(true); }}>Open permissions</Button>}
                    </DialogFooter>
                </DialogContent>
            </Dialog>
            <Dialog open={details && !approvalOpen} onOpenChange={setDetails}>
                <DialogContent className="hex-work-expert max-h-[88vh] overflow-y-auto sm:max-w-5xl">
                    <DialogTitle>{detailSection === 'permissions' ? 'Work permissions' : 'Work details'}</DialogTitle>
                    <DialogDescription>{run?.target}</DialogDescription>
                    <div className="flex flex-wrap gap-2">
                        <Button size="sm" variant="outline" onClick={() => setDetailSection('permissions')}>Permissions</Button>
                        <Button size="sm" variant="outline" disabled={!!busy || !state?.operations.some((op) => op.result)} onClick={() => void act('/report', {}, 'Saving report')}>Save report</Button>
                    </div>
                    {detailSection === 'permissions' && <section className="space-y-2 rounded-lg border p-4 text-sm">
                        <p>{scope?.executionMode === 'AUTONOMOUS' ? 'Automatic within approved scope' : scope?.executionMode === 'ASSISTED' ? 'Ask before running a plan' : 'Ask for each action'}</p>
                        {scope?.methods?.length ? <p>Approved tools: {scope.methods.join(', ')}</p> : null}
                        {scope?.expiresAt ? <p>Expires {new Date(scope.expiresAt * 1000).toLocaleString()}</p> : null}
                        {run && (
                            <div>
                                <p className="mb-2 text-muted-foreground">Choose permissions for a new task</p>
                                <div className="flex flex-wrap gap-2">
                                    {([['MANUAL', 'Manual'], ['ASSISTED', 'Semi-auto'], ['AUTOMATIC', 'Fully auto']] as const).map(([mode, label]) => (
                                        <Link className="hex-small-button" key={mode} to={`/work?target=${encodeURIComponent(state?.web?.configuration.url || run.target)}&mode=${mode}`}>{label}</Link>
                                    ))}
                                </div>
                            </div>
                        )}
                    </section>}
            {state?.coverage && (
                <details className="mx-auto mb-4 max-w-4xl text-xs text-slate-500"><summary className="cursor-pointer">Phase coverage · {state.coverage.completed} checks completed · {state.coverage.pending} remaining</summary>
                <section aria-label="Assessment phase coverage" className="hex-work-card mx-auto mb-5 max-w-4xl p-4 text-xs">
                    <p className="mb-3 text-sm text-slate-200">Assessment coverage · {state.coverage.completed} tools completed · {state.coverage.pending} remaining</p>
                    <div className="grid gap-2 sm:grid-cols-2">
                        {state.coverage.phases.map((phase) => (
                            <div key={phase.phase} className="rounded-lg border border-white/10 p-2">
                                <p className="text-slate-200">{phase.phase.replaceAll('_', ' ')} · {phase.status.replaceAll('_', ' ')}</p>
                                <p className="mt-1 text-slate-500">{phase.tools.join(', ') || 'Requires additional scope or approval'}</p>
                            </div>
                        ))}
                    </div>
                    <details className="mt-3 text-slate-400"><summary className="cursor-pointer">All tools and skipped checks</summary>
                        {state.coverage.tools.map((tool) => <p className="mt-2" key={tool.tool}>{tool.tool} · {tool.status} {tool.reason && '· ' + tool.reason}</p>)}
                    </details>
                    <p className="mt-3 text-slate-500">{state.coverage.limitation}</p>
                </section>
                </details>
            )}
                <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,1fr)_340px]">
                    <div className="min-w-0 space-y-5">
                        <section className="hex-work-card p-5">
                            <div className="mb-4 flex items-center justify-between gap-4">
                                <div className="flex items-center gap-2 text-sm">
                                    <Activity className="size-4 text-red-300" />
                                    <h2>Live activity</h2>
                                </div>
                                <span className="rounded-full border border-white/10 px-2 py-1 text-[10px] text-slate-400">
                                    {connected ? 'Live events' : 'Reconnecting'} · {live}
                                </span>
                            </div>
                            <p className="mb-5 text-sm leading-6 text-slate-400">
                                {settings?.objective || run?.notes || 'Loading the persisted objective.'}
                            </p>
                            {count > 0 && (
                                <div className="mb-5">
                                    <div className="mb-2 flex justify-between text-[10px] text-slate-500">
                                        <span>
                                            {completed} of {count} recorded operations finished
                                        </span>
                                        <span>{state?.activeExecutions || 0} running</span>
                                    </div>
                                    <progress
                                        className="h-1.5 w-full accent-red-500"
                                        max={count}
                                        value={completed}
                                    />
                                </div>
                            )}
                            {plan?.data?.workflow && (
                                <div className="mb-5 rounded-xl border border-red-500/15 bg-red-500/[.025] p-4">
                                    <h3 className="mb-2 text-xs font-medium text-red-300">Heretic plan</h3>
                                    <p className="text-sm text-slate-300">{plan.data.workflow.summary}</p>
                                    <ol className="mt-3 space-y-2">
                                        {plan.data.workflow.steps.map((step, i) => (
                                            <li
                                                className="flex gap-2 text-xs text-slate-500"
                                                key={i}
                                            >
                                                <span className="text-red-300">{i + 1}.</span>
                                                <span>
                                                    <strong className="text-slate-300">{step.tool}</strong> ·{' '}
                                                    {step.reason}
                                                </span>
                                            </li>
                                        ))}
                                    </ol>
                                </div>
                            )}
                            {automation?.error && <p className="mb-3 text-sm text-amber-300">{automation.error}</p>}
                            {automation?.recoveryReason && (
                                <p className="mb-3 text-xs text-amber-300">{automation.recoveryReason}</p>
                            )}
                            {!state?.plans.length && state?.scope && (
                                <Button
                                    className="mb-5"
                                    disabled={!!busy}
                                    onClick={() => void planWork()}
                                    size="sm"
                                    variant="outline"
                                >
                                    <RefreshCw className="size-3" />
                                    Generate Heretic plan
                                </Button>
                            )}
                            <div className="space-y-4">
                                {events.slice(-80).map((event) => (
                                    <div
                                        className="flex items-start gap-3"
                                        key={event.sequence}
                                    >
                                        <span className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full border border-white/10 bg-black/15">
                                            <CircleDot
                                                className={
                                                    'size-3 ' +
                                                    (event.severity === 'ERROR' ? 'text-red-400' : 'text-slate-500')
                                                }
                                            />
                                        </span>
                                        <div className="min-w-0 flex-1">
                                            <div className="flex flex-wrap items-center gap-x-3 text-[10px] text-slate-600">
                                                <span>{new Date(event.createdAt).toLocaleTimeString()}</span>
                                                <span>{event.phase}</span>
                                            </div>
                                            <p className="mt-1 text-xs leading-6 break-words text-slate-300">
                                                {event.message}
                                            </p>
                                            {event.stdout && (
                                                <details className="mt-2 text-xs text-slate-500">
                                                    <summary className="cursor-pointer">Recorded output</summary>
                                                    <pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap">
                                                        {event.stdout}
                                                    </pre>
                                                </details>
                                            )}
                                        </div>
                                    </div>
                                ))}
                                {!events.length && (
                                    <p className="text-xs text-slate-500">
                                        Waiting for persisted activity. No work is reported until the backend records
                                        it.
                                    </p>
                                )}
                            </div>
                        </section>
                        <section className="hex-work-card p-5">
                            <h2 className="mb-4 text-sm">Operations & evidence</h2>
                            {!!state?.reconnaissanceRegistry?.length && (
                                <details className="mb-4 rounded-lg border border-white/10 p-3">
                                    <summary className="cursor-pointer text-xs font-medium">
                                        Assessment tool availability
                                    </summary>
                                    <ul className="mt-3 grid gap-2 text-xs sm:grid-cols-2">
                                        {state.reconnaissanceRegistry.map((entry) => (
                                            <li
                                                className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-black/10 px-3 py-2"
                                                key={entry.toolId ?? entry.name}
                                            >
                                                <span>{entry.name}{entry.version || entry.localInstallation?.version ? ` · ${entry.version ?? entry.localInstallation?.version}` : ''}</span>
                                                <span className="text-slate-400">
                                                    {entry.localInstallation?.status === 'verified'
                                                        ? 'local install verified · worker setup required'
                                                        : entry.localInstallation?.status === 'failed'
                                                          ? 'local installation failed'
                                                          : entry.localInstallation?.status === 'verification_failed'
                                                            ? 'local installation needs verification'
                                                            : entry.executionState === 'inventory_only'
                                                        ? 'installed · execution not enabled'
                                                        : entry.availability}
                                                </span>
                                            </li>
                                        ))}
                                    </ul>
                                </details>
                            )}
                            {state?.scope?.executionMode === 'MANUAL' && (
                                <div className="mb-4 flex flex-wrap gap-2">
                                    <select
                                        aria-label="Reviewed manual tool"
                                        className="hex-select text-xs"
                                        onChange={(e) => setTool(e.target.value)}
                                        value={tool}
                                    >
                                        {(state.capabilities || [])
                                            .filter((c) => c.available && c.scopePermitted === true)
                                            .map((c) => (
                                                <option key={c.name}>{c.name}</option>
                                            ))}
                                    </select>
                                    <Button
                                        disabled={!!busy || !tool}
                                        onClick={() =>
                                            void act(
                                                '/operations',
                                                { ...state.scope?.toolDefaults?.[tool], tool },
                                                'Proposing',
                                            )
                                        }
                                        size="sm"
                                        variant="outline"
                                    >
                                        Propose action
                                    </Button>
                                </div>
                            )}
                            {state?.operations.map((op) => (
                                <div
                                    className="mb-2 rounded-xl border border-white/5 p-3"
                                    key={op.id}
                                >
                                    <button
                                        className="flex w-full items-center gap-3 text-left"
                                        onClick={() => void observe(op)}
                                    >
                                        {op.status === 'complete' ? (
                                            <CheckCircle2 className="size-4 text-emerald-400" />
                                        ) : op.status === 'running' ? (
                                            <LoaderCircle className="size-4 animate-spin text-red-400" />
                                        ) : (
                                            <Terminal className="size-4 text-slate-500" />
                                        )}
                                        <span className="flex-1 text-xs">
                                            {op.tool}
                                            <span className="ml-2 text-[10px] text-slate-500">
                                                {op.result?.privilegeCategory === 'approved-capability-broker'
                                                    ? `Approved broker UID ${op.result.brokerUid ?? 'unconfirmed'} (IPC UID ${op.result.clientUid})`
                                                    : op.result?.privilegeCategory === 'dedicated-ai-worker'
                                                      ? `AI worker UID ${op.result.workerUid} (IPC UID ${op.result.clientUid})`
                                                      : op.result?.effectiveUid !== undefined
                                                        ? `Normal host UID ${op.result.effectiveUid}`
                                                        : 'Identity recorded at execution'}
                                            </span>
                                            <span className="ml-2 text-slate-500">
                                                {op.status}
                                                {op.result?.exitCode !== undefined
                                                    ? ` · exit ${op.result.exitCode}`
                                                    : ''}
                                            </span>
                                        </span>
                                        <ChevronRight className="size-3 text-slate-500" />
                                    </button>
                                    {op.status === 'proposed' && (
                                        <div className="mt-3">
                                            <code className="block overflow-x-auto text-[10px] text-slate-400">
                                                {op.argv?.join(' ')}
                                            </code>
                                            <Button
                                                className="mt-2"
                                                disabled={!!busy}
                                                onClick={() =>
                                                    void act(
                                                        `/operations/${op.id}/approve`,
                                                        {
                                                            fingerprint: op.fingerprint,
                                                        },
                                                        'Approving exact action',
                                                    )
                                                }
                                                size="sm"
                                                variant="outline"
                                            >
                                                Approve exact action
                                            </Button>
                                        </div>
                                    )}
                                    {op.cancelRequested && op.status === 'running' && <p role="status">Stop requested</p>}
                                    {['approved', 'proposed', 'running'].includes(op.status) && (
                                        <Button
                                            aria-label={`Cancel operation ${op.id}`}
                                            disabled={!!cancelling || op.cancelRequested}
                                            onClick={() => void cancelOperation(op.id)}
                                            size="sm"
                                            variant="outline"
                                        >
                                            <Square className="size-3" /> Cancel action
                                        </Button>
                                    )}
                                    {op.status === 'approved' && (
                                        <Button
                                            className="mt-2"
                                            disabled={!!busy}
                                            onClick={() => void act(`/operations/${op.id}/launch`, {}, 'Launching')}
                                            size="sm"
                                        >
                                            Run approved action
                                        </Button>
                                    )}
                                </div>
                            ))}
                            {!count && <p className="text-xs text-slate-500">No tool dispatch has been recorded.</p>}
                        </section>
                        {state?.web && (
                            <details className="hex-work-card p-5">
                                <summary className="cursor-pointer text-sm">
                                    Browser, observed findings & lab verification
                                </summary>
                                <div className="mt-5">
                                    <WebsiteResults
                                        onRefresh={() => refresh.current()}
                                        runId={runId}
                                        state={state.web}
                                    />
                                </div>
                            </details>
                        )}
                        <details
                            className="hex-work-card hex-work-expert p-5"
                            open={['permissions', 'tools', 'terminal'].includes(detailSection)}
                        >
                            <summary className="cursor-pointer text-sm">
                                Advanced assessment controls & terminal
                            </summary>
                            <div className="mt-5 space-y-5">
                                {run && (
                                    <>
                                        <LabPanel run={run} />
                                        <PrivilegedCapability
                                            mode={state?.scope?.executionMode}
                                            onRefresh={() => refresh.current()}
                                            permitted={!!state?.scope?.methods?.includes('lab_privileged')}
                                            runId={runId}
                                        />
                                        <NativeTerminal runId={runId} />
                                        <OperatorTerminal runId={runId} />
                                    </>
                                )}
                            </div>
                        </details>
                    </div>
                    <aside className="min-w-0 space-y-5">
                        <section className="hex-work-card p-5">
                            <h2 className="mb-3 text-sm">Evidence inspector</h2>
                            {selected ? (
                                <>
                                    <div className="mb-3 flex justify-between text-xs">
                                        <span>{selected.tool}</span>
                                        <span className="text-slate-500">{selected.status}</span>
                                    </div>
                                    <details className="text-xs text-slate-400">
                                        <summary className="cursor-pointer">Validated arguments</summary>
                                        <pre className="mt-2 max-h-48 overflow-auto text-[10px] whitespace-pre-wrap">
                                            {JSON.stringify(selected.argv, null, 2)}
                                        </pre>
                                    </details>
                                    {selected.result ? (
                                        <>
                                            <p className="my-3 text-[10px] break-all text-slate-500">
                                                {selected.result.evidenceId}
                                                <br />
                                                SHA-256 {selected.result.evidenceChecksum}
                                            </p>
                                            <pre className="max-h-96 overflow-auto rounded-lg bg-black/30 p-3 text-[11px] leading-6 text-slate-300">
                                                {selected.result.stdout || 'No stdout recorded.'}
                                                {selected.result.stderr ? `\nSTDERR\n${selected.result.stderr}` : ''}
                                            </pre>
                                        </>
                                    ) : (
                                        <p className="mt-3 text-xs text-slate-500">No completed result recorded.</p>
                                    )}
                                </>
                            ) : (
                                <p className="text-xs leading-6 text-slate-500">
                                    Select an operation to inspect its real output, arguments and evidence checksum.
                                </p>
                            )}
                        </section>
                        <section className="hex-work-card p-5">
                            <h2 className="mb-3 text-sm">Assessment report</h2>
                            {state?.latestReportId ? (
                                <>
                                    <p className="mb-3 text-[10px] break-all text-slate-500">{state.latestReportId}</p>
                                    <div className="grid grid-cols-2 gap-2">
                                        {['pdf', 'json', 'markdown', 'html'].map((format) => (
                                            <a
                                                className="rounded-lg border border-white/10 px-3 py-2 text-center text-xs text-slate-300 hover:border-red-500/30"
                                                download
                                                href={`${API}/reports/${state.latestReportId}/export/${format}`}
                                                key={format}
                                            >
                                                {format.toUpperCase()}
                                            </a>
                                        ))}
                                    </div>
                                </>
                            ) : (
                                <p className="text-xs leading-6 text-slate-500">
                                    A report is available after evidence is recorded. Save report keeps results and
                                    review status together.
                                </p>
                            )}
                        </section>
                        <details className="hex-work-card p-5">
                            <summary className="cursor-pointer text-sm">Public CVE research</summary>
                            <p className="my-3 text-xs leading-5 text-slate-500">
                                Research NVD advisories separately from target testing. A matching advisory is not proof
                                of vulnerability.
                            </p>
                            <form
                                className="space-y-2"
                                onSubmit={(e) => {
                                    e.preventDefault();
                                    void search();
                                }}
                            >
                                <select
                                    aria-label="Advisory source"
                                    className="hex-select w-full"
                                    onChange={(e) => setResearchSource(e.target.value)}
                                    value={researchSource}
                                >
                                    <option value="nvd">NVD product / CVE</option>
                                    <option value="kev">CISA KEV · exact CVE</option>
                                </select>
                                <Input
                                    aria-label="CVE or observed product version"
                                    maxLength={100}
                                    onChange={(e) => setQuery(e.target.value)}
                                    placeholder="CVE ID or observed product/version"
                                    value={query}
                                />
                                <Button
                                    disabled={!!busy || query.trim().length < 3}
                                    size="sm"
                                >
                                    Search public advisories
                                </Button>
                            </form>
                            {research.map((item) => (
                                <div
                                    className="mt-4 border-t border-white/10 pt-3"
                                    key={item.id}
                                >
                                    <a
                                        className="text-xs break-all text-red-300"
                                        href={item.research.source}
                                        rel="noopener noreferrer"
                                        target="_blank"
                                    >
                                        {item.research.source.includes('cisa.gov') ? 'CISA KEV' : 'NVD'} ·{' '}
                                        {item.research.query}
                                    </a>
                                    <p className="mt-2 text-[10px] text-amber-200">{item.research.applicability}</p>
                                    {item.research.data?.vulnerabilities?.map(({ cve }) => (
                                        <div
                                            className="mt-3"
                                            key={cve.id}
                                        >
                                            <a
                                                className="text-xs font-semibold text-slate-300"
                                                href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.id)}`}
                                                rel="noopener noreferrer"
                                                target="_blank"
                                            >
                                                {cve.id}
                                            </a>
                                            <p className="mt-1 text-xs leading-5 text-slate-500">
                                                {cve.descriptions?.find((d) => d.lang === 'en')?.value}
                                            </p>
                                            <details className="mt-2 text-[10px] text-slate-500">
                                                <summary>Version ranges / required configuration</summary>
                                                <pre className="max-h-48 overflow-auto whitespace-pre-wrap">
                                                    {JSON.stringify(cve.configurations, null, 2)}
                                                </pre>
                                            </details>
                                            {cve.references
                                                ?.filter((r) => /^https:\/\//.test(r.url))
                                                .slice(0, 3)
                                                .map((ref) => (
                                                    <a
                                                        className="mt-1 block truncate text-[10px] text-red-300"
                                                        href={ref.url}
                                                        key={ref.url}
                                                        rel="noopener noreferrer"
                                                        target="_blank"
                                                    >
                                                        {ref.url}
                                                    </a>
                                                ))}
                                        </div>
                                    ))}
                                </div>
                            ))}
                        </details>
                    </aside>
                </div>
                </DialogContent>
            </Dialog>
            {busy && (
                <div
                    className="fixed right-5 bottom-5 flex items-center gap-2 rounded-xl border border-red-500/20 bg-[#21151c] p-3 text-xs shadow-xl"
                    role="status"
                >
                    <LoaderCircle className="size-3 animate-spin" />
                    {busy}
                </div>
            )}
        </div>
    );
}
