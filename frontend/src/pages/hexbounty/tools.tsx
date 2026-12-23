import { PackageCheck, Search, ShieldCheck, Wrench } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';

import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';

import ApplicationControlCenter from './application-control-center';
import { type ApiTool, listCollection } from './hexbounty-api';
import KaliInventory from './kali-inventory';
import { SafetyNotice, WorkspacePage } from './workspace-ui';

export default function HexBountyTools() {
    const [tools, setTools] = useState<ApiTool[]>([]);
    const [error, setError] = useState('');
    const [query, setQuery] = useState('');

    useEffect(() => {
        listCollection<ApiTool>('tools')
            .then((data) => setTools(data.tools || []))
            .catch((reason: unknown) =>
                setError(reason instanceof Error ? reason.message : 'Tool inventory unavailable'),
            );
    }, []);

    const filteredTools = useMemo(() => {
        const normalized = query.trim().toLowerCase();

        if (!normalized) {
            return tools;
        }

        return tools.filter((tool) => {
            const haystack = [tool.name, tool.group, tool.location, tool.version ?? '', tool.health ?? '']
                .join(' ')
                .toLowerCase();

            return haystack.includes(normalized);
        });
    }, [query, tools]);

    return (
        <WorkspacePage
            description="Inspect local application integrations, connection receipts and reviewed tool capabilities."
            eyebrow="Application workspace"
            icon={<Wrench className="size-6" />}
            title="Application control center"
        >
            <SafetyNotice>
                Only server-reported tools are shown. No demo tools are presented and no package installation is
                triggered by this page.
            </SafetyNotice>
            <ApplicationControlCenter />
            <KaliInventory />
            {error && <p className="text-destructive text-sm">{error}</p>}
            <Card className="border-red-500/15 bg-[linear-gradient(180deg,rgba(17,21,32,0.96),rgba(11,15,22,0.92))]">
                <CardHeader className="flex flex-col gap-4 border-b border-red-500/10 pb-4 sm:flex-row sm:items-center sm:justify-between">
                    <div>
                        <CardTitle className="flex items-center gap-2 text-white">
                            <PackageCheck className="size-4 text-red-300" /> Approved tool registry
                        </CardTitle>
                        <CardDescription>{tools.length} persisted or server-reported tool(s)</CardDescription>
                    </div>
                    <div className="relative w-full max-w-sm">
                        <Search className="text-muted-foreground pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2" />
                        <Input
                            aria-label="Search tool inventory"
                            className="bg-[#0b0f16] pl-9"
                            onChange={(event) => setQuery(event.target.value)}
                            placeholder="Search tools..."
                            value={query}
                        />
                    </div>
                </CardHeader>
                <CardContent className="p-0">
                    {filteredTools.length ? (
                        <div className="grid gap-3 p-3 sm:grid-cols-2 xl:grid-cols-3">
                            {filteredTools.map((tool) => (
                                <div
                                    className="rounded-2xl border border-red-500/10 bg-[#0d121a]/90 p-4 shadow-[0_0_0_1px_rgba(255,255,255,0.02)]"
                                    key={tool.name}
                                >
                                    <div className="mb-3 flex items-start justify-between gap-2">
                                        <div>
                                            <p className="text-lg font-semibold text-white">{tool.name}</p>
                                            <p className="text-muted-foreground mt-1 text-xs tracking-[0.18em] uppercase">
                                                {tool.group || 'General'}
                                            </p>
                                        </div>
                                        <Badge
                                            className={
                                                tool.health === 'healthy'
                                                    ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                                                    : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
                                            }
                                            variant="outline"
                                        >
                                            {tool.health || 'unknown'}
                                        </Badge>
                                    </div>
                                    <dl className="space-y-2 text-sm">
                                        <div className="flex items-center justify-between gap-3">
                                            <dt className="text-muted-foreground">Version</dt>
                                            <dd className="font-mono text-xs text-slate-200">
                                                {tool.version || 'unavailable'}
                                            </dd>
                                        </div>
                                        <div className="flex items-center justify-between gap-3">
                                            <dt className="text-muted-foreground">Path</dt>
                                            <dd className="max-w-[12rem] truncate font-mono text-[10px] text-slate-300">
                                                {tool.location || 'unknown'}
                                            </dd>
                                        </div>
                                        <div className="flex items-center justify-between gap-3">
                                            <dt className="text-muted-foreground">Scope</dt>
                                            <dd className="text-slate-200">
                                                {tool.readOnly ? 'read-only' : 'mutating'}
                                            </dd>
                                        </div>
                                        <div className="flex items-center justify-between gap-3">
                                            <dt className="text-muted-foreground">Approval</dt>
                                            <dd className="text-slate-200">
                                                {tool.requiresApproval ? 'required' : 'not required'}
                                            </dd>
                                        </div>
                                    </dl>
                                    {tool.requiresApproval && (
                                        <div className="mt-4 inline-flex items-center gap-2 rounded-full border border-amber-500/20 bg-amber-500/10 px-2.5 py-1 text-[10px] font-medium tracking-[0.2em] text-amber-200 uppercase">
                                            <ShieldCheck className="size-3" /> approval gated
                                        </div>
                                    )}
                                </div>
                            ))}
                        </div>
                    ) : (
                        <div className="p-6 text-sm text-slate-300">No tool inventory matches the current filter.</div>
                    )}
                </CardContent>
            </Card>
        </WorkspacePage>
    );
}
