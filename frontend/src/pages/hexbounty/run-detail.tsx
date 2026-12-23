import { Check, ClipboardList, FileText, LockKeyhole, ScrollText, Terminal } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useParams } from 'react-router-dom';

import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Progress } from '@/components/ui/progress';
import { routes } from '@/lib/routes';

import {
    type ApiEvent,
    type ApiRun,
    approveRun,
    assessmentCommandPreview,
    cancelRun,
    type CommandPreview,
    createAssessment,
    executeRun,
    getRun,
    listEvents,
    listFindings,
    listWorkflowTasks,
    openRunStream,
    type ProposalUsage,
    proposeRun,
} from './hexbounty-api';
import LabPanel from './lab-panel';
import OperatorTerminal from './operator-terminal';
import { WORKSPACE_PHASES } from './workspace-data';
import { PhaseBadge, SafetyNotice, WorkspacePage } from './workspace-ui';

export default function HexBountyRunDetail() {
    const { runId = '' } = useParams();
    const [run, setRun] = useState<ApiRun>();
    const [events, setEvents] = useState<ApiEvent[]>([]);
    const [workflowTasks, setWorkflowTasks] = useState<Awaited<ReturnType<typeof listWorkflowTasks>>['tasks']>([]);
    const [findings, setFindings] = useState<Awaited<ReturnType<typeof listFindings>>['findings']>([]);
    const [workflowLoading, setWorkflowLoading] = useState(true);
    const [approved, setApproved] = useState(false);
    const [scopedMode, setScopedMode] = useState(false);
    const [assessmentPreviews, setAssessmentPreviews] = useState<
        Record<string, { approved: boolean; preview: CommandPreview }>
    >({});
    const [assessmentScheme, setAssessmentScheme] = useState<'http' | 'https'>('https');
    const [assessmentPort, setAssessmentPort] = useState('8543');
    const [tool, setTool] = useState('curl');
    const [intent, setIntent] = useState('Inspect HTTPS headers');
    const [proposing, setProposing] = useState(false);
    const [assessmentSubmitting, setAssessmentSubmitting] = useState(false);
    const [executionState, setExecutionState] = useState('');
    const [proposalUsage, setProposalUsage] = useState<ProposalUsage>();
    const [error, setError] = useState('');
    const refreshRequest = useRef<AbortController | undefined>(undefined);

    const refreshWorkflowData = useCallback(
        async (signal?: AbortSignal) => {
            refreshRequest.current?.abort();
            const controller = new AbortController();
            refreshRequest.current = controller;
            const abortRefresh = () => controller.abort();
            signal?.addEventListener('abort', abortRefresh, { once: true });

            if (signal?.aborted) {
                controller.abort();
            }

            setWorkflowLoading(true);

            try {
                const [persistedTasks, persistedFindings] = await Promise.all([
                    listWorkflowTasks(runId, controller.signal),
                    listFindings(runId, controller.signal),
                ]);

                if (controller.signal.aborted) {
                    return;
                }

                setWorkflowTasks(persistedTasks.tasks);
                setFindings(persistedFindings.findings);
            } catch (reason: unknown) {
                if (!controller.signal.aborted) {
                    setError(reason instanceof Error ? reason.message : 'Workflow data unavailable');
                }
            } finally {
                signal?.removeEventListener('abort', abortRefresh);

                if (refreshRequest.current === controller) {
                    refreshRequest.current = undefined;
                    setWorkflowLoading(false);
                }
            }
        },
        [runId],
    );

    useEffect(() => {
        if (!runId) {
            return;
        }

        const controller = new AbortController();
        Promise.all([getRun(runId, controller.signal), listEvents(runId, controller.signal)])
            .then(([persistedRun, persistedEvents]) => {
                if (controller.signal.aborted) {
                    return;
                }

                setRun(persistedRun);
                setEvents(persistedEvents.events);
            })
            .catch((reason: unknown) => {
                if (!controller.signal.aborted) {
                    setError(reason instanceof Error ? reason.message : 'Run unavailable');
                }
            });
        const initialRefresh = window.setTimeout(() => {
            void refreshWorkflowData(controller.signal);
        }, 0);
        const source = openRunStream(runId, (event) => {
            setEvents((current) =>
                current.some((item) => item.sequence === event.sequence) ? current : [...current, event],
            );
            void refreshWorkflowData(controller.signal);
        });
        source.onerror = () => undefined;

        return () => {
            window.clearTimeout(initialRefresh);
            controller.abort();
            source.close();
        };
    }, [refreshWorkflowData, runId]);

    const hasActiveWorkflow = workflowTasks.some((task) => task.status === 'queued' || task.status === 'running');
    useEffect(() => {
        if (!runId || !hasActiveWorkflow) {
            return;
        }

        const controller = new AbortController();
        const timer = window.setInterval(() => {
            void refreshWorkflowData(controller.signal);
        }, 1000);

        return () => {
            window.clearInterval(timer);
            controller.abort();
        };
    }, [hasActiveWorkflow, refreshWorkflowData, runId]);

    useEffect(() => {
        if (!run) {
            return;
        }

        const controller = new AbortController();
        const port = assessmentPort ? Number(assessmentPort) : undefined;
        Promise.all(
            [...new Set(['httpx', 'nuclei', tool, 'whatweb'])].map(async (assessmentTool) => {
                const usesPort = ['curl', 'httpx', 'nuclei', 'whatweb'].includes(assessmentTool);
                const result = await assessmentCommandPreview(
                    run.id,
                    assessmentTool,
                    run.target,
                    assessmentScheme,
                    usesPort ? port : undefined,
                    controller.signal,
                );

                return [assessmentTool, result] as const;
            }),
        )
            .then((results) => {
                if (!controller.signal.aborted) {
                    setAssessmentPreviews(Object.fromEntries(results));
                }
            })
            .catch((reason: unknown) => {
                if (!controller.signal.aborted) {
                    setError(reason instanceof Error ? reason.message : 'Command preview unavailable');
                }
            });

        return () => controller.abort();
    }, [assessmentPort, assessmentScheme, run, tool]);

    const completed = useMemo(
        () => (run ? WORKSPACE_PHASES.filter((phase) => phaseState(run, phase.key) === 'complete').length : 0),
        [run],
    );

    const propose = async () => {
        if (!run || proposing) {
            return;
        }

        setProposing(true);
        setApproved(false);
        setError('');

        try {
            const result = await proposeRun(run.id, intent);
            setTool(result.proposal.tool);
            setProposalUsage({
                outputTokens: result.proposal.outputTokens || 0,
                promptTokens: result.proposal.promptTokens || 0,
                totalTokens: result.proposal.totalTokens || 0,
            });
            setExecutionState(`Proposed: ${result.commandPreview}`);
        } catch (reason: unknown) {
            setError(reason instanceof Error ? reason.message : 'Proposal failed');
        } finally {
            setProposing(false);
        }
    };

    const approve = async () => {
        if (!run || !currentPreview) {
            return;
        }

        try {
            await approveRun(run.id, currentPreview);
            setApproved(true);
        } catch (reason: unknown) {
            setError(reason instanceof Error ? reason.message : 'Approval failed');
        }
    };

    const execute = async () => {
        if (!run || !currentPreview) {
            return;
        }

        try {
            const result = await executeRun(run.id, {
                path: currentPreview.path,
                ports: currentPreview.ports,
                scheme: currentPreview.scheme,
                target: run.target,
                tool,
            });
            setExecutionState(`Started: ${result.commandPreview}`);
            setApproved(false);
            void refreshWorkflowData();
        } catch (reason: unknown) {
            setError(reason instanceof Error ? reason.message : 'Execution failed');
        }
    };

    const currentPreview = assessmentPreviews[tool]?.preview;
    const currentCommandApproved = assessmentPreviews[tool]?.approved === true;
    const allAssessmentCommandsApproved = ['httpx', 'whatweb', 'nuclei'].every(
        (name) => assessmentPreviews[name]?.approved === true,
    );

    const cancel = async () => {
        if (!run) {
            return;
        }

        try {
            await cancelRun(run.id);
            setExecutionState('Cancellation requested.');
            void refreshWorkflowData();
        } catch (reason: unknown) {
            setError(reason instanceof Error ? reason.message : 'Cancellation failed');
        }
    };

    const startAssessment = async () => {
        if (!run || assessmentSubmitting) {
            return;
        }

        setAssessmentSubmitting(true);
        setError('');

        try {
            await createAssessment(run.id, {
                port: assessmentPort ? Number(assessmentPort) : undefined,
                scheme: assessmentScheme,
                target: run.target,
            });
            setExecutionState('Automated assessment queued.');
            await refreshWorkflowData();
        } catch (reason: unknown) {
            setError(reason instanceof Error ? reason.message : 'Assessment start failed');
        } finally {
            setAssessmentSubmitting(false);
        }
    };

    const approveAssessmentTool = async (assessmentTool: 'httpx' | 'nuclei' | 'whatweb') => {
        const command = assessmentPreviews[assessmentTool]?.preview;

        if (!run || !command) {
            return;
        }

        try {
            await approveRun(run.id, command);
            setAssessmentPreviews((current) => ({
                ...current,
                [assessmentTool]: { approved: true, preview: command },
            }));
            setError('');
        } catch (reason: unknown) {
            setError(reason instanceof Error ? reason.message : 'Approval failed');
        }
    };

    if (!run) {
        return (
            <WorkspacePage
                description="Loading the authenticated run record."
                eyebrow="Run detail"
                icon={<ClipboardList className="size-6" />}
                title="Assessment run"
            >
                <p className="text-muted-foreground text-sm">{error || 'Loading…'}</p>
            </WorkspacePage>
        );
    }

    return (
        <WorkspacePage
            description="Every phase is visible and every event is attributable to the authenticated scoped run."
            eyebrow="Run detail"
            icon={<ClipboardList className="size-6" />}
            title={run.program}
        >
            <SafetyNotice>
                Run data and the event stream come from the backend. The selected operator-authorized mode governs
                validated typed commands. Execution records real output and never creates a finding automatically.
            </SafetyNotice>
            {error && <p className="text-destructive text-sm">{error}</p>}
            <div className="flex flex-wrap items-center gap-2">
                <PhaseBadge
                    status={
                        run.status === 'complete'
                            ? 'complete'
                            : run.status === 'awaiting-approval' ||
                                run.status === 'failed' ||
                                run.status === 'cancelled'
                              ? 'blocked'
                              : 'active'
                    }
                />
                <span className="text-muted-foreground font-mono text-xs">{run.id}</span>
                <span className="text-muted-foreground text-xs">Target: {run.target}</span>
            </div>
            {proposalUsage && (
                <Card>
                    <CardHeader>
                        <CardTitle>Token usage</CardTitle>
                        <CardDescription>One bounded local Heretic proposal call.</CardDescription>
                    </CardHeader>
                    <CardContent className="grid gap-2 text-sm sm:grid-cols-3">
                        <span>Prompt: {proposalUsage.promptTokens}</span>
                        <span>Output: {proposalUsage.outputTokens}</span>
                        <span>Total: {proposalUsage.totalTokens}</span>
                    </CardContent>
                </Card>
            )}
            <OperatorTerminal runId={run.id} />
            <LabPanel
                onScopedMode={setScopedMode}
                run={run}
            />
            <section className="grid gap-6 xl:grid-cols-[minmax(0,1.2fr)_minmax(340px,0.8fr)]">
                <div className="grid gap-6">
                    <Card>
                        <CardHeader>
                            <CardTitle>Job timeline</CardTitle>
                            <CardDescription>{run.mode} mode · authenticated SSE enabled</CardDescription>
                        </CardHeader>
                        <CardContent className="space-y-4">
                            {WORKSPACE_PHASES.some((phase) => phase.key === run.currentPhase) ? (
                                <>
                                    {' '}
                                    <Progress value={(completed / WORKSPACE_PHASES.length) * 100} />
                                    <div className="grid gap-2 sm:grid-cols-2">
                                        {WORKSPACE_PHASES.map((phase) => (
                                            <div
                                                className="border-border/60 flex items-center justify-between gap-3 rounded-lg border px-3 py-2"
                                                key={phase.key}
                                            >
                                                <div className="min-w-0">
                                                    <p className="truncate text-sm font-medium">{phase.label}</p>
                                                    <p className="text-muted-foreground truncate text-xs">
                                                        {phase.detail}
                                                    </p>
                                                </div>
                                                <PhaseBadge status={phaseState(run, phase.key)} />
                                            </div>
                                        ))}
                                    </div>
                                </>
                            ) : (
                                <p>
                                    Run status: {run.status} · Controller phase: {run.currentPhase}
                                </p>
                            )}
                        </CardContent>
                    </Card>
                    <Card className="border-cyan-500/20 bg-black/20">
                        <CardHeader>
                            <CardTitle className="flex items-center gap-2">
                                <Terminal className="text-primary size-4" /> Live terminal and events
                            </CardTitle>
                            <CardDescription>
                                Replays persisted events, then listens for authenticated SSE updates.
                            </CardDescription>
                        </CardHeader>
                        <CardContent>
                            <pre className="min-h-48 overflow-auto rounded-lg border border-white/10 bg-slate-950 p-4 font-mono text-xs leading-6 text-cyan-200">
                                {events
                                    .map(
                                        (event) =>
                                            `${event.sequence} [${event.severity}] ${event.message}${event.stdout ? `\n${event.stdout}` : ''}${event.stderr ? `\n${event.stderr}` : ''}`,
                                    )
                                    .join('\n') || 'No events recorded.'}
                            </pre>
                        </CardContent>
                    </Card>
                </div>
                <div className="grid content-start gap-6">
                    {!scopedMode && (
                        <Card className="border-amber-500/25 bg-amber-500/[0.04]">
                            <CardHeader>
                                <CardTitle className="flex items-center gap-2">
                                    <LockKeyhole className="size-4 text-amber-300" /> Human approval gate
                                </CardTitle>
                                <CardDescription>Required before validation or any intrusive action.</CardDescription>
                            </CardHeader>
                            <CardContent className="space-y-4">
                                <div className="rounded-lg border border-amber-500/20 bg-black/10 p-3 font-mono text-xs leading-6">
                                    <span className="text-emerald-300">
                                        authorization: {run.authorizationConfirmed ? 'confirmed' : 'missing'}
                                    </span>
                                    <br />
                                    Commands are built from validated typed proposals; model-generated shell text is
                                    never executed.
                                    <br />
                                    <span className="text-amber-300">execution: {run.status}</span>
                                </div>
                                <Button
                                    disabled={approved || currentCommandApproved || proposing || !currentPreview}
                                    onClick={approve}
                                    variant={approved || currentCommandApproved ? 'secondary' : 'default'}
                                >
                                    {approved || currentCommandApproved ? (
                                        <>
                                            <Check /> Approval recorded
                                        </>
                                    ) : (
                                        'Record operator approval'
                                    )}
                                </Button>
                                <div className="space-y-1 rounded-lg border border-amber-500/20 p-3">
                                    <span className="text-xs font-semibold">Backend-generated command preview</span>
                                    {currentPreview ? (
                                        <>
                                            <code className="text-muted-foreground block text-[0.68rem] leading-5 break-all">
                                                {currentPreview.command}
                                            </code>
                                            <span className="text-muted-foreground block text-[0.65rem]">
                                                {currentPreview.target} · {currentPreview.executionLocation} ·
                                                fingerprint {currentPreview.fingerprint}
                                            </span>
                                        </>
                                    ) : (
                                        <span className="text-muted-foreground block text-xs">
                                            Loading command preview…
                                        </span>
                                    )}
                                </div>
                                <div className="space-y-2 border-t border-amber-500/20 pt-4">
                                    <div className="grid gap-2 text-xs">
                                        <div className="grid gap-1 sm:grid-cols-3">
                                            <span>Target: {run.target}</span>
                                            <span>Scheme: {assessmentScheme}</span>
                                            <span>Port: {assessmentPort || 'default'}</span>
                                        </div>
                                        <span>Execution location: shown per backend preview</span>
                                        <span>Required approval: one exact approval per command</span>
                                    </div>
                                    <div className="space-y-2 rounded-lg border border-amber-500/20 p-3">
                                        {(['httpx', 'whatweb', 'nuclei'] as const).map((assessmentTool) => {
                                            const result = assessmentPreviews[assessmentTool];
                                            const isApproved = result?.approved === true;

                                            return (
                                                <div
                                                    className="space-y-1"
                                                    key={assessmentTool}
                                                >
                                                    <div className="flex items-center justify-between gap-2 text-xs">
                                                        <span className="font-semibold uppercase">
                                                            {assessmentTool}
                                                        </span>
                                                        <Button
                                                            disabled={isApproved || proposing || !result}
                                                            onClick={() => approveAssessmentTool(assessmentTool)}
                                                            size="sm"
                                                            variant={isApproved ? 'secondary' : 'outline'}
                                                        >
                                                            {isApproved ? 'Approved' : 'Approve exact command'}
                                                        </Button>
                                                    </div>
                                                    <code className="text-muted-foreground block text-[0.68rem] leading-5 break-all">
                                                        {result?.preview.command ||
                                                            'Loading authoritative command preview…'}
                                                    </code>
                                                    {result && (
                                                        <span className="text-muted-foreground block text-[0.65rem]">
                                                            {result.preview.target} ·{' '}
                                                            {result.preview.scheme || 'default scheme'} · port{' '}
                                                            {result.preview.ports?.[0] || 'default'} ·{' '}
                                                            {result.preview.executionLocation} · fingerprint{' '}
                                                            {result.preview.fingerprint}
                                                        </span>
                                                    )}
                                                </div>
                                            );
                                        })}
                                    </div>
                                    <div className="grid gap-2 sm:grid-cols-2">
                                        <label
                                            className="text-xs"
                                            htmlFor="assessment-scheme"
                                        >
                                            Scheme
                                            <select
                                                className="bg-background mt-1 w-full rounded-md border px-3 py-2 text-sm"
                                                id="assessment-scheme"
                                                onChange={(event) => {
                                                    setAssessmentScheme(event.target.value as 'http' | 'https');
                                                }}
                                                value={assessmentScheme}
                                            >
                                                <option value="https">https</option>
                                                <option value="http">http</option>
                                            </select>
                                        </label>
                                        <label
                                            className="text-xs"
                                            htmlFor="assessment-port"
                                        >
                                            Port
                                            <input
                                                className="bg-background mt-1 w-full rounded-md border px-3 py-2 text-sm"
                                                id="assessment-port"
                                                inputMode="numeric"
                                                onChange={(event) => {
                                                    setAssessmentPort(event.target.value.replace(/\D/g, ''));
                                                }}
                                                value={assessmentPort}
                                            />
                                        </label>
                                    </div>
                                    <label
                                        className="text-muted-foreground text-xs"
                                        htmlFor="assessment-tool"
                                    >
                                        Approved read-only tool
                                    </label>
                                    <select
                                        className="bg-background w-full rounded-md border px-3 py-2 text-sm"
                                        disabled={proposing}
                                        id="assessment-tool"
                                        onChange={(event) => {
                                            setTool(event.target.value);
                                            setApproved(false);
                                        }}
                                        value={tool}
                                    >
                                        <option value="curl">curl HTTPS headers</option>
                                        <option value="dig">dig DNS lookup</option>
                                        <option value="nslookup">nslookup DNS lookup</option>
                                        <option value="nmap">nmap top ports</option>
                                        <option value="whoami">whoami local identity</option>
                                        <option value="uname">uname local OS</option>
                                        <option value="kali_id">Kali host id</option>
                                        <option value="kali_whoami">Kali host whoami</option>
                                        <option value="kali_uname">Kali host uname</option>
                                        <option value="kali_id_version">Kali host id version</option>
                                        <option value="kali_whoami_version">Kali host whoami version</option>
                                        <option value="kali_uname_version">Kali host uname version</option>
                                    </select>
                                    <label htmlFor="tool-intent">Ask local Ollama for one tool</label>
                                    <input
                                        className="bg-background w-full rounded-md border px-3 py-2 text-sm"
                                        id="tool-intent"
                                        maxLength={500}
                                        onChange={(event) => setIntent(event.target.value)}
                                        value={intent}
                                    />
                                    <Button
                                        disabled={proposing || !intent.trim()}
                                        onClick={propose}
                                        size="sm"
                                        variant="outline"
                                    >
                                        {proposing ? 'Proposing…' : 'Propose one tool'}
                                    </Button>
                                    <div className="flex gap-2">
                                        <Button
                                            disabled={!allAssessmentCommandsApproved || assessmentSubmitting}
                                            onClick={startAssessment}
                                            size="sm"
                                            variant="outline"
                                        >
                                            {assessmentSubmitting ? 'Queueing assessment…' : 'Run web assessment'}
                                        </Button>
                                        <Button
                                            disabled={!(approved || currentCommandApproved)}
                                            onClick={execute}
                                            size="sm"
                                        >
                                            Run approved tool
                                        </Button>
                                        <Button
                                            onClick={cancel}
                                            size="sm"
                                            variant="outline"
                                        >
                                            Cancel
                                        </Button>
                                    </div>
                                    {executionState && (
                                        <p className="text-muted-foreground text-xs">{executionState}</p>
                                    )}
                                </div>
                            </CardContent>
                        </Card>
                    )}
                    <Card>
                        <CardHeader>
                            <CardTitle className="flex items-center gap-2">
                                <ScrollText className="size-4" /> Unified logs
                            </CardTitle>
                            <CardDescription>{events.length} persisted event(s)</CardDescription>
                        </CardHeader>
                        <CardContent className="space-y-3">
                            {events.map((event) => (
                                <div
                                    className="border-border/60 border-b pb-3 last:border-0 last:pb-0"
                                    key={event.sequence}
                                >
                                    <div className="flex items-center justify-between gap-2">
                                        <span className="text-muted-foreground font-mono text-[0.68rem]">
                                            {new Date(event.createdAt).toLocaleTimeString()}
                                        </span>
                                        <span className="text-primary text-[0.68rem] font-semibold">
                                            {event.severity} · {event.phase}
                                        </span>
                                    </div>
                                    <p className="mt-1 text-sm">{event.message}</p>
                                </div>
                            ))}
                        </CardContent>
                    </Card>
                    <Card>
                        <CardHeader>
                            <CardTitle>Findings</CardTitle>
                            <CardDescription>{findings.length} evidence-linked observation(s)</CardDescription>
                        </CardHeader>
                        <CardContent className="space-y-3">
                            {workflowLoading && (
                                <p className="text-muted-foreground text-xs">Refreshing workflow data…</p>
                            )}
                            {findings.length === 0 ? (
                                <p className="text-muted-foreground text-sm">
                                    {workflowTasks.some((task) => task.status === 'failed')
                                        ? 'No findings were generated; one or more workflow tasks failed.'
                                        : hasActiveWorkflow
                                          ? 'Workflow is running; findings will appear when results are persisted.'
                                          : 'No persisted findings.'}
                                </p>
                            ) : (
                                findings.map((finding) => (
                                    <div
                                        className="rounded-lg border p-3"
                                        key={finding.id}
                                    >
                                        <div className="flex justify-between gap-3 text-sm">
                                            <span>{finding.detectionType}</span>
                                            <span className="text-muted-foreground">{finding.severity}</span>
                                        </div>
                                        <p className="text-muted-foreground mt-1 text-xs">
                                            {finding.tool} · evidence:{finding.evidenceId} ·{' '}
                                            {finding.verificationStatus}
                                        </p>
                                        <p className="mt-2 text-sm">{finding.reproductionNotes}</p>
                                    </div>
                                ))
                            )}
                        </CardContent>
                    </Card>
                </div>
            </section>
            <Card>
                <CardHeader>
                    <CardTitle className="flex items-center gap-2">
                        <FileText className="size-4" /> Evidence
                    </CardTitle>
                    <CardDescription>
                        {workflowTasks.reduce((count, task) => count + (task.evidence?.length || 0), 0)} structured
                        record(s) from durable workflow tasks.
                    </CardDescription>
                </CardHeader>
                <CardContent>
                    {workflowLoading && workflowTasks.length === 0 && (
                        <p className="text-muted-foreground mb-3 text-xs">Loading tasks and evidence…</p>
                    )}
                    {workflowTasks.length > 0 && (
                        <div className="mb-4 space-y-3">
                            {workflowLoading && (
                                <p className="text-muted-foreground text-xs">Refreshing task status and evidence…</p>
                            )}
                            {workflowTasks.map((task) => (
                                <div
                                    className="rounded-lg border p-3"
                                    key={task.id}
                                >
                                    <div className="flex items-center justify-between gap-2 text-xs">
                                        <span className="font-mono">{task.tool}</span>
                                        <span className="text-muted-foreground">{task.status}</span>
                                    </div>
                                    <p className="text-muted-foreground mt-2 text-xs">
                                        {task.tool.startsWith('kali_') ? 'Kali host' : 'Application container'} · Exit{' '}
                                        {task.exitCode} · {task.durationMs} ms
                                    </p>
                                    {task.stdout && <pre className="mt-2 overflow-auto text-xs">{task.stdout}</pre>}
                                    {task.stderr && (
                                        <pre className="text-destructive mt-2 overflow-auto text-xs">{task.stderr}</pre>
                                    )}
                                    {task.error && <p className="text-destructive mt-2 text-xs">{task.error}</p>}
                                    {task.evidence?.map((item, index) => (
                                        <pre
                                            className="text-muted-foreground mt-2 overflow-auto text-xs"
                                            key={`${task.id}-${index}`}
                                        >
                                            {JSON.stringify(item.data, null, 2)}
                                        </pre>
                                    ))}
                                </div>
                            ))}
                        </div>
                    )}
                    <Button
                        asChild
                        variant="outline"
                    >
                        <Link to={routes.hexbounty.reports}>
                            Open report drafts <FileText />
                        </Link>
                    </Button>
                </CardContent>
            </Card>
        </WorkspacePage>
    );
}

function phaseState(run: ApiRun, key: string): 'active' | 'blocked' | 'complete' | 'queued' {
    const index = WORKSPACE_PHASES.findIndex((phase) => phase.key === key);
    const current = WORKSPACE_PHASES.findIndex((phase) => phase.key === run.currentPhase);

    if (run.status === 'awaiting-approval' && key === 'approval') {
        return 'blocked';
    }

    if (index < current) {
        return 'complete';
    }

    if (index === current) {
        return 'active';
    }

    return key === 'validation' ? 'blocked' : 'queued';
}
