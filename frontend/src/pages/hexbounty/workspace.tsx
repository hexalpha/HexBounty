import { ArrowRight, FileText, PackageCheck, Plus, ShieldCheck } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';

import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Progress } from '@/components/ui/progress';
import { routes } from '@/lib/routes';

import AssessmentHealth from './assessment-health';
import {
    type ApiRun,
    listEvents,
    listRuns,
    listRuntimeProviders,
    listWorkflowTasks,
    type WorkflowTask,
} from './hexbounty-api';
import { WORKSPACE_PHASES, type WorkspacePhaseStatus } from './workspace-data';
import { PhaseBadge, SafetyNotice, WorkspacePage, WorkspaceStat } from './workspace-ui';

export default function HexBountyWorkspace() {
    const [runs, setRuns] = useState<ApiRun[]>([]);
    const [tasks, setTasks] = useState<WorkflowTask[]>([]);
    const [modelStatus, setModelStatus] = useState('Unavailable');
    const [error, setError] = useState('');
    const [auditCount, setAuditCount] = useState<number>();

    useEffect(() => {
        let active = true;
        let generation = 0;

        const refresh = async () => {
            const current = ++generation;

            try {
                const [{ runs: persistedRuns }, providers] = await Promise.all([listRuns(), listRuntimeProviders()]);
                let latestTasks: WorkflowTask[] = [];
                let latestAuditCount = 0;

                if (persistedRuns[0]) {
                    const [taskData, eventData] = await Promise.all([
                        listWorkflowTasks(persistedRuns[0].id),
                        listEvents(persistedRuns[0].id),
                    ]);
                    latestTasks = taskData.tasks;
                    latestAuditCount = eventData.events.filter((event) => event.eventType === 'audit').length;
                }

                if (active && current === generation) {
                    setRuns(persistedRuns);
                    setModelStatus(providers.length ? `${providers.length} provider(s) configured` : 'No providers available');
                    setTasks(latestTasks);
                    setAuditCount(latestAuditCount);
                    setError('');
                }
            } catch (reason: unknown) {
                if (active && current === generation) {
                    setError(reason instanceof Error ? reason.message : 'Workspace unavailable');
                }
            }
        };

        void refresh();
        const timer = window.setInterval(() => void refresh(), 10000);

        return () => {
            active = false;
            window.clearInterval(timer);
        };
    }, []);

    const latest = runs[0];
    const completed = latest
        ? WORKSPACE_PHASES.filter((phase) => phaseStatus(latest, phase.key) === 'complete').length
        : 0;

    const progressPercent =
        latest?.status === 'complete' ? 100 : Math.round((completed / WORKSPACE_PHASES.length) * 100);

    return (
        <WorkspacePage
            description="Coordinate authorized security assessments with server-persisted scope, audit events, and the operator-selected execution mode."
            eyebrow="HexBounty control plane"
            icon={<ShieldCheck className="size-6" />}
            title="Assessment workspace"
        >
            <SafetyNotice>
                This view reads the authenticated HexBounty API. No demo run, command, finding, or artifact is created
                by the frontend. Execution follows the initial operator authorization and selected mode; planning cannot
                expand scope.
            </SafetyNotice>
            <div className="flex flex-wrap gap-3">
                <Button asChild>
                    <Link to="/new-website">New website assessment / owned lab</Link>
                </Button>
            </div>
            <AssessmentHealth />
            {error && <p className="text-destructive text-sm" role="alert">{error} · Workspace refresh failed; displayed values may be stale.</p>}
            <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                <WorkspaceStat
                    detail="Persisted for this user and tenant"
                    label="Assessment runs"
                    value={runs.length}
                />
                <WorkspaceStat
                    detail="Durable workflow tasks"
                    label="Queued jobs"
                    value={tasks.filter((task) => task.status === 'queued' || task.status === 'running').length}
                />
                <WorkspaceStat
                    detail="Loaded audit events for the latest assessment"
                    label="Audit events"
                    value={auditCount ?? 'Checking'}
                />
                <WorkspaceStat
                    detail="Loaded from the authenticated provider registry"
                    label="Model status"
                    value={modelStatus}
                />
            </section>
            {!latest ? (
                <Card className="border-red-500/15 bg-[linear-gradient(180deg,rgba(17,21,32,0.96),rgba(11,15,22,0.92))]">
                    <CardHeader>
                        <CardTitle>No persisted assessment runs</CardTitle>
                        <CardDescription>
                            Create a scoped intake to exercise the backend persistence boundary.
                        </CardDescription>
                    </CardHeader>
                    <CardContent>
                        <Button asChild>
                            <Link to={routes.hexbounty.newRun}>
                                <Plus /> Create scoped intake
                            </Link>
                        </Button>
                    </CardContent>
                </Card>
            ) : (
                <Card className="border-red-500/15 bg-[radial-gradient(circle_at_top_right,rgba(239,35,60,0.12),transparent_28%),linear-gradient(180deg,rgba(17,21,32,0.96),rgba(12,15,22,0.92))]">
                    <CardHeader className="flex flex-row items-start justify-between gap-4">
                        <div>
                            <CardTitle className="text-2xl text-white">{latest.program}</CardTitle>
                            <CardDescription>
                                {latest.target} · {latest.status}
                            </CardDescription>
                        </div>
                        <PhaseBadge
                            status={
                                latest.status === 'complete'
                                    ? 'complete'
                                    : latest.status === 'awaiting-approval' ||
                                        latest.status === 'failed' ||
                                        latest.status === 'cancelled'
                                      ? 'blocked'
                                      : 'active'
                            }
                        />
                    </CardHeader>
                    <CardContent className="space-y-5">
                        <div className="grid gap-3 sm:grid-cols-3">
                            <div className="rounded-xl border border-red-500/10 bg-black/10 p-3">
                                <p className="text-muted-foreground text-xs tracking-[0.18em] uppercase">Mode</p>
                                <p className="mt-2 text-sm font-medium text-white">{latest.mode}</p>
                            </div>
                            <div className="rounded-xl border border-red-500/10 bg-black/10 p-3">
                                <p className="text-muted-foreground text-xs tracking-[0.18em] uppercase">
                                    Current phase
                                </p>
                                <p className="mt-2 text-sm font-medium text-white">{latest.currentPhase}</p>
                            </div>
                            <div className="rounded-xl border border-red-500/10 bg-black/10 p-3">
                                <p className="text-muted-foreground text-xs tracking-[0.18em] uppercase">Run ID</p>
                                <p className="mt-2 truncate font-mono text-xs text-white">{latest.id}</p>
                            </div>
                        </div>
                        {WORKSPACE_PHASES.some((phase) => phase.key === latest.currentPhase) ? (
                            <>
                                {' '}
                                <div className="rounded-xl border border-red-500/10 bg-[#0b0f16] p-3">
                                    <div className="mb-2 flex items-center justify-between text-xs tracking-[0.18em] text-slate-300 uppercase">
                                        <span>Execution progress</span>
                                        <span>{progressPercent}%</span>
                                    </div>
                                    <Progress value={progressPercent} />
                                </div>
                                <div className="grid gap-2 sm:grid-cols-2">
                                    {WORKSPACE_PHASES.slice(0, 6).map((phase) => (
                                        <div
                                            className="flex items-center justify-between gap-3 rounded-lg border border-red-500/10 bg-black/10 px-3 py-2"
                                            key={phase.key}
                                        >
                                            <span className="text-sm text-slate-200">{phase.label}</span>
                                            <PhaseBadge status={phaseStatus(latest, phase.key)} />
                                        </div>
                                    ))}
                                </div>
                            </>
                        ) : (
                            <p>
                                Run status: {latest.status} · Controller phase: {latest.currentPhase}
                            </p>
                        )}
                        <Button
                            asChild
                            size="sm"
                        >
                            <Link to={routes.hexbounty.run(latest.id)}>
                                Open run detail <ArrowRight />
                            </Link>
                        </Button>
                    </CardContent>
                </Card>
            )}
            <div className="flex flex-wrap gap-2">
                <Button
                    asChild
                    variant="outline"
                >
                    <Link to={routes.hexbounty.tools}>
                        <PackageCheck /> Tool inventory
                    </Link>
                </Button>
                <Button
                    asChild
                    variant="outline"
                >
                    <Link to={routes.hexbounty.reports}>
                        <FileText /> Reports
                    </Link>
                </Button>
            </div>
        </WorkspacePage>
    );
}

function phaseStatus(run: ApiRun, key: string): WorkspacePhaseStatus {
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
