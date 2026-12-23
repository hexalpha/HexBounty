import type { ReactNode } from 'react';

import { Activity, AlertTriangle, CheckCircle2, CircleDot, LockKeyhole } from 'lucide-react';

import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { cn } from '@/lib/utils';

import { phaseStatusLabel, type WorkspacePhaseStatus } from './workspace-data';

export function PhaseBadge({ status }: { status: WorkspacePhaseStatus }) {
    const Icon =
        status === 'complete'
            ? CheckCircle2
            : status === 'blocked'
              ? LockKeyhole
              : status === 'active'
                ? Activity
                : CircleDot;
    const className = {
        active: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300',
        blocked: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
        complete: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
        queued: 'border-slate-500/30 bg-slate-500/10 text-slate-300',
    }[status];

    return (
        <Badge
            className={cn('gap-1.5', className)}
            variant="outline"
        >
            <Icon className="size-3" /> {phaseStatusLabel(status)}
        </Badge>
    );
}

export function SafetyNotice({ children }: { children: ReactNode }) {
    return (
        <Card className="border-amber-500/25 bg-amber-500/[0.04]">
            <CardContent className="flex items-start gap-3 pt-4">
                <AlertTriangle className="mt-0.5 size-4 shrink-0 text-amber-300" />
                <div className="text-muted-foreground text-sm leading-6">{children}</div>
            </CardContent>
        </Card>
    );
}

export function WorkspacePage({
    children,
    description,
    eyebrow,
    icon,
    title,
}: {
    children: ReactNode;
    description: string;
    eyebrow: string;
    icon: ReactNode;
    title: string;
}) {
    return (
        <div className="min-h-full bg-[radial-gradient(circle_at_top_right,rgba(34,211,238,0.12),transparent_36%),radial-gradient(circle_at_bottom_left,rgba(99,102,241,0.1),transparent_32%)]">
            <div className="mx-auto flex w-full max-w-[1600px] flex-col gap-6 p-4 sm:p-6">
                <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
                    <div className="flex items-start gap-3">
                        <div className="border-primary/30 bg-primary/10 text-primary mt-0.5 rounded-xl border p-3">
                            {icon}
                        </div>
                        <div>
                            <p className="text-primary text-[0.68rem] font-semibold tracking-[0.24em] uppercase">
                                {eyebrow}
                            </p>
                            <h1 className="mt-1 text-2xl font-semibold tracking-tight sm:text-3xl">{title}</h1>
                            <p className="text-muted-foreground mt-2 max-w-3xl text-sm leading-6">{description}</p>
                        </div>
                    </div>
                    <Badge
                        className="w-fit gap-1.5 border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                        variant="outline"
                    >
                        <LockKeyhole className="size-3" /> Read-only by default
                    </Badge>
                </div>
                {children}
            </div>
        </div>
    );
}

export function WorkspaceStat({ detail, label, value }: { detail: string; label: string; value: number | string }) {
    return (
        <Card className="border-white/10 bg-white/[0.03]">
            <CardHeader className="pb-2">
                <CardDescription>{label}</CardDescription>
                <CardTitle className="text-2xl tabular-nums">{value}</CardTitle>
            </CardHeader>
            <CardContent className="text-muted-foreground text-xs">{detail}</CardContent>
        </Card>
    );
}
