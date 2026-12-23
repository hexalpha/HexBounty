import type { ReactNode } from 'react';

import { useQuery } from '@apollo/client/react';
import { formatDistanceToNow } from 'date-fns';
import {
    Activity,
    AlertTriangle,
    ArrowUpRight,
    Bot,
    CheckCircle2,
    CircleDollarSign,
    Cpu,
    ExternalLink,
    FileText,
    GitFork,
    Globe,
    ListChecks,
    MessageSquare,
    ShieldCheck,
    Terminal,
    Wifi,
    XCircle,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';

import type { FlowFragmentFragment } from '@/graphql/types';

import { MetricCard } from '@/components/dashboard';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { FlowsDocument, FlowsStatsTotalDocument, StatusType, ToolcallsStatsTotalDocument } from '@/graphql/types';
import { BRANDING } from '@/lib/branding';
import { routes } from '@/lib/routes';
import { listRuntimeProviders } from '@/pages/hexbounty/hexbounty-api';

import { OperationsVisuals, SecurityIllustration } from './operations-visuals';

export function DashboardOverview() {
    const [llmModel, setLlmModel] = useState('Checking provider…');
    const [llmState, setLlmState] = useState<'checking' | 'configured' | 'unavailable'>('checking');
    const { data: flowsData, error: flowsError, loading: flowsLoading } = useQuery(FlowsDocument);
    const { data: flowStatsData, error: flowStatsError, loading: flowStatsLoading } = useQuery(FlowsStatsTotalDocument);
    const {
        data: toolcallsData,
        error: toolcallsError,
        loading: toolcallsLoading,
    } = useQuery(ToolcallsStatsTotalDocument);

    const flows = flowsData?.flows ?? [];
    const stats = flowStatsData?.flowsStatsTotal;
    const activeFlows = flows.filter(
        (flow) => flow.status === StatusType.Running || flow.status === StatusType.Waiting,
    );
    const completedFlows = flows.filter((flow) => flow.status === StatusType.Finished);
    const connectedAgents = flows.reduce(
        (count, flow) => count + (flow.terminals?.filter((terminal) => terminal.connected).length ?? 0),
        0,
    );
    const recentFlows = [...flows]
        .sort((left, right) => new Date(right.updatedAt).getTime() - new Date(left.updatedAt).getTime())
        .slice(0, 6);
    const overviewError = flowsError || flowStatsError;

    useEffect(() => {
        listRuntimeProviders()
            .then((providers) => {
                const provider = providers.find((item) => item.name === 'custom') ?? providers[0];

                if (provider?.defaultModel) {
                    setLlmModel(provider.defaultModel);
                    setLlmState('configured');
                } else {
                    setLlmModel('Unavailable');
                    setLlmState('unavailable');
                }
            })
            .catch(() => {
                setLlmModel('Unavailable');
                setLlmState('unavailable');
            });
    }, []);

    return (
        <div className="flex flex-col gap-6">
            <section className="relative overflow-hidden rounded-2xl border border-red-500/20 bg-[#10131c] shadow-[0_12px_48px_rgba(0,0,0,0.22)]">
                <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_90%_0%,rgba(239,35,60,0.20),transparent_45%),linear-gradient(120deg,rgba(34,40,57,0.45),transparent_70%)]" />
                <div className="relative flex flex-col justify-between gap-5 px-6 py-7 md:flex-row md:items-center md:px-8">
                    <div>
                        <div className="mb-3 inline-flex items-center gap-2 rounded-full border border-red-400/20 bg-red-400/10 px-3 py-1 text-[11px] font-semibold tracking-[0.18em] text-red-300 uppercase">
                            <ShieldCheck className="size-3.5" /> Security workspace
                        </div>
                        <h2 className="text-3xl font-semibold tracking-tight text-white md:text-4xl">
                            HexBounty command center
                        </h2>
                        <p className="mt-2 max-w-xl text-sm leading-6 text-slate-400">
                            Manage assessments, review evidence, and monitor your security workflows in one place.
                        </p>
                    </div>
                    <div className="flex shrink-0 items-center gap-4">
                        <div className="hidden w-44 lg:block xl:w-52">
                            <SecurityIllustration />
                        </div>
                        <Button
                            asChild
                            className="shrink-0 gap-2"
                        >
                            <Link to={routes.hexbounty.newRun}>
                                New scoped run <ArrowUpRight className="size-4" />
                            </Link>
                        </Button>
                    </div>
                </div>
                <div className="relative border-t border-white/5 p-5 md:px-8">
                    <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                        <MetricCard
                            description={overviewError ? 'Dashboard data unavailable' : 'Currently running or waiting'}
                            error={!!overviewError && !flowsData}
                            icon={<Activity className="text-primary size-4" />}
                            loading={flowsLoading && !flowsData}
                            title="Active tasks"
                            value={activeFlows.length}
                        />
                        <MetricCard
                            description={overviewError ? 'Dashboard data unavailable' : 'Completed security workflows'}
                            error={!!overviewError && !flowsData}
                            icon={<CheckCircle2 className="size-4 text-emerald-400" />}
                            loading={flowsLoading && !flowsData}
                            title="Completed tasks"
                            value={completedFlows.length}
                        />
                        <MetricCard
                            description={
                                stats ? `${stats.totalAssistantsCount} agent runs recorded` : 'No agent data available'
                            }
                            error={!!flowStatsError && !flowStatsData}
                            icon={<Bot className="size-4 text-indigo-400" />}
                            loading={flowStatsLoading && !flowStatsData}
                            title="Agent activity"
                            value={connectedAgents}
                        />
                        <MetricCard
                            description={toolcallsData ? 'Across authorized workflows' : 'Tool telemetry unavailable'}
                            error={!!toolcallsError && !toolcallsData}
                            icon={<ListChecks className="size-4 text-amber-400" />}
                            loading={toolcallsLoading && !toolcallsData}
                            title="Tool calls"
                            value={toolcallsData?.toolcallsStatsTotal.totalCount ?? 0}
                        />
                    </div>
                </div>
            </section>

            <section
                aria-label="Workspace shortcuts"
                className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3"
            >
                {[
                    {
                        description: 'Scope and run assessments',
                        icon: ShieldCheck,
                        label: 'Assessments',
                        to: routes.hexbounty.workspace,
                    },
                    { description: 'Discuss and analyze', icon: MessageSquare, label: 'Chat', to: routes.chat },
                    { description: 'Coordinate a work session', icon: Globe, label: 'Work', to: routes.work },
                    {
                        description: 'Review saved evidence',
                        icon: FileText,
                        label: 'Reports',
                        to: routes.hexbounty.reports,
                    },
                    {
                        description: 'Review tool availability',
                        icon: Terminal,
                        label: 'Tools',
                        to: routes.hexbounty.tools,
                    },
                    {
                        description: 'Configure model providers',
                        icon: Cpu,
                        label: 'Models',
                        to: routes.hexbounty.models,
                    },
                ].map(({ description, icon: Icon, label, to }) => (
                    <Link
                        className="group flex items-center gap-3 rounded-xl border border-white/10 bg-[#111722] p-4 transition-colors hover:border-red-400/40 hover:bg-[#171d2a]"
                        key={label}
                        to={to}
                    >
                        <span className="rounded-lg border border-red-400/15 bg-red-400/10 p-2 text-red-300">
                            <Icon className="size-5" />
                        </span>
                        <span className="min-w-0 flex-1">
                            <span className="block text-sm font-semibold text-white">{label}</span>
                            <span className="block text-xs text-slate-400">{description}</span>
                        </span>
                        <ArrowUpRight className="size-4 text-slate-500 group-hover:text-red-300" />
                    </Link>
                ))}
            </section>

            {!flowsError && <OperationsVisuals flows={flows} />}

            <Card className="border-red-500/15 bg-[radial-gradient(circle_at_top_right,rgba(239,35,60,0.12),transparent_36%),linear-gradient(180deg,rgba(17,21,32,0.95),rgba(12,15,22,0.92))]">
                <CardHeader className="flex flex-row items-start justify-between gap-4">
                    <div>
                        <CardTitle>HexBounty assessment workspace</CardTitle>
                        <CardDescription>
                            Scope-gated runs, human approval, evidence, and offline model status.
                        </CardDescription>
                    </div>
                    <Badge
                        className="border-amber-500/30 bg-amber-500/10 text-amber-300"
                        variant="outline"
                    >
                        Read-only default
                    </Badge>
                </CardHeader>
                <CardContent className="grid gap-4 sm:grid-cols-[1fr_auto_auto] sm:items-center">
                    <div className="grid gap-1 text-sm">
                        <span className="font-medium text-white">Scope and approval controls</span>
                        <span className="text-muted-foreground text-xs">
                            Review authorization and evidence in the assessment workspace.
                        </span>
                    </div>
                    <Button
                        asChild
                        size="sm"
                        variant="outline"
                    >
                        <Link to={routes.hexbounty.workspace}>Open workspace</Link>
                    </Button>
                    <Button
                        asChild
                        size="sm"
                    >
                        <Link to={routes.hexbounty.newRun}>New scoped run</Link>
                    </Button>
                </CardContent>
            </Card>

            <section className="grid gap-6 xl:grid-cols-[minmax(0,1.5fr)_minmax(280px,0.75fr)]">
                <Card className="overflow-hidden border-red-500/15 bg-[#101722]/90">
                    <CardHeader className="flex flex-row items-start justify-between gap-4 border-b border-red-500/10 pb-4">
                        <div>
                            <CardTitle>Recent execution results</CardTitle>
                            <CardDescription>Latest security workflows and their current state.</CardDescription>
                        </div>
                        <Button
                            asChild
                            size="sm"
                            variant="outline"
                        >
                            <Link to={routes.flows}>
                                View tasks
                                <ExternalLink className="size-3.5" />
                            </Link>
                        </Button>
                    </CardHeader>
                    <CardContent>
                        {flowsLoading && !flowsData ? (
                            <div className="text-muted-foreground flex min-h-40 items-center justify-center text-sm">
                                Loading execution history…
                            </div>
                        ) : recentFlows.length === 0 ? (
                            <EmptyDashboardState
                                description={
                                    overviewError
                                        ? 'The API did not return execution data.'
                                        : 'Create a security task to begin collecting results.'
                                }
                                icon={<GitFork className="size-5" />}
                                title={overviewError ? 'Execution data unavailable' : 'No executions yet'}
                            />
                        ) : (
                            <div className="divide-border divide-y">
                                {recentFlows.map((flow) => (
                                    <RecentFlowRow
                                        flow={flow}
                                        key={flow.id}
                                    />
                                ))}
                            </div>
                        )}
                    </CardContent>
                </Card>

                <div className="grid gap-6 sm:grid-cols-2 xl:grid-cols-1">
                    <Card className="border-red-500/15 bg-[#101722]/90">
                        <CardHeader className="pb-3">
                            <CardTitle className="text-base">System health</CardTitle>
                            <CardDescription>Based on the latest application responses.</CardDescription>
                        </CardHeader>
                        <CardContent className="grid gap-3">
                            <HealthRow
                                icon={<ShieldCheck className="size-4" />}
                                label="Backend API"
                                state={
                                    overviewError
                                        ? 'Unavailable'
                                        : flowsLoading && !flowsData
                                          ? 'Checking'
                                          : 'Connected'
                                }
                                tone={overviewError ? 'danger' : 'success'}
                            />
                            <HealthRow
                                icon={<Wifi className="size-4" />}
                                label="Live updates"
                                state="Monitored"
                                tone="neutral"
                            />
                            <HealthRow
                                icon={<Cpu className="size-4" />}
                                label={`LLM · ${llmModel}`}
                                state={
                                    llmState === 'configured'
                                        ? 'Configured'
                                        : llmState === 'checking'
                                          ? 'Checking'
                                          : 'Unavailable'
                                }
                                tone={llmState === 'configured' ? 'success' : 'warning'}
                            />
                        </CardContent>
                    </Card>

                    <Card className="border-red-500/15 bg-[#101722]/90">
                        <CardHeader className="pb-3">
                            <CardTitle className="text-base">Findings posture</CardTitle>
                            <CardDescription>Evidence remains sourced from completed reports.</CardDescription>
                        </CardHeader>
                        <CardContent className="flex items-start gap-3">
                            <div className="rounded-lg bg-amber-400/10 p-2 text-amber-300">
                                <AlertTriangle className="size-5" />
                            </div>
                            <div>
                                <p className="text-sm font-medium">No critical roll-up available</p>
                                <p className="text-muted-foreground mt-1 text-xs leading-5">
                                    HexBounty does not invent severity counts. Open a report to review verified
                                    findings.
                                </p>
                            </div>
                        </CardContent>
                    </Card>
                </div>
            </section>

            <Card className="border-red-500/15 bg-[#101722]/90">
                <CardHeader>
                    <CardTitle>Workspace snapshot</CardTitle>
                    <CardDescription>Totals returned by the existing application telemetry.</CardDescription>
                </CardHeader>
                <CardContent className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                    <SnapshotValue
                        icon={<GitFork className="size-4" />}
                        label="Security tasks"
                        value={stats?.totalFlowsCount ?? '—'}
                    />
                    <SnapshotValue
                        icon={<ListChecks className="size-4" />}
                        label="Subtasks"
                        value={stats?.totalSubtasksCount ?? '—'}
                    />
                    <SnapshotValue
                        icon={<Bot className="size-4" />}
                        label="Assistants"
                        value={stats?.totalAssistantsCount ?? '—'}
                    />
                    <SnapshotValue
                        icon={<CircleDollarSign className="size-4" />}
                        label="LLM cost"
                        value="Not exposed"
                    />
                </CardContent>
            </Card>

            <p className="text-muted-foreground text-center text-xs">
                {BRANDING.productName} reports reflect application data only. Keep testing limited to authorized
                environments.
            </p>
        </div>
    );
}

function EmptyDashboardState({ description, icon, title }: { description: string; icon: ReactNode; title: string }) {
    return (
        <div className="text-muted-foreground flex min-h-40 flex-col items-center justify-center gap-2 text-center">
            <div className="bg-muted rounded-lg p-2">{icon}</div>
            <p className="text-sm font-medium">{title}</p>
            <p className="max-w-sm text-xs">{description}</p>
        </div>
    );
}

function HealthRow({
    icon,
    label,
    state,
    tone,
}: {
    icon: ReactNode;
    label: string;
    state: string;
    tone: 'danger' | 'neutral' | 'success' | 'warning';
}) {
    const toneClass = {
        danger: 'text-red-400',
        neutral: 'text-muted-foreground',
        success: 'text-emerald-400',
        warning: 'text-amber-400',
    }[tone];

    return (
        <div className="flex items-center justify-between gap-3 text-sm">
            <span className="text-muted-foreground flex min-w-0 items-center gap-2">
                <span className={toneClass}>{icon}</span>
                <span className="truncate">{label}</span>
            </span>
            <span className={`shrink-0 text-xs font-medium ${toneClass}`}>{state}</span>
        </div>
    );
}

function RecentFlowRow({ flow }: { flow: FlowFragmentFragment }) {
    const isFailure = flow.status === StatusType.Failed;

    return (
        <Link
            className="hover:bg-accent/50 flex items-center gap-3 px-1 py-3 transition-colors"
            to={routes.flow(flow.id)}
        >
            <div className="bg-primary/10 text-primary flex size-8 shrink-0 items-center justify-center rounded-lg">
                {isFailure ? <XCircle className="size-4 text-red-400" /> : <GitFork className="size-4" />}
            </div>
            <div className="min-w-0 flex-1">
                <p className="truncate text-sm font-medium">{flow.title || `Security task #${flow.id}`}</p>
                <p className="text-muted-foreground mt-0.5 text-xs">
                    {formatDistanceToNow(new Date(flow.updatedAt), { addSuffix: true })} · {flow.provider.name}
                </p>
            </div>
            <StatusBadge status={flow.status} />
        </Link>
    );
}

function SnapshotValue({ icon, label, value }: { icon: ReactNode; label: string; value: number | string }) {
    return (
        <div className="bg-muted/40 flex items-center gap-3 rounded-xl border px-4 py-3">
            <span className="text-primary">{icon}</span>
            <div>
                <div className="text-lg font-semibold tabular-nums">{value}</div>
                <div className="text-muted-foreground text-xs">{label}</div>
            </div>
        </div>
    );
}

function StatusBadge({ status }: { status: StatusType }) {
    const variant =
        status === StatusType.Failed ? 'destructive' : status === StatusType.Finished ? 'default' : 'secondary';

    return <Badge variant={variant}>{status}</Badge>;
}
