import { BrainCircuit, CircleOff, ServerCog } from 'lucide-react';
import { useEffect, useState } from 'react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';

import { listCollection, listRuntimeProviders, request, type RuntimeProvider } from './hexbounty-api';
import { SafetyNotice, WorkspacePage } from './workspace-ui';

export default function HexBountyModels() {
    const [models, setModels] = useState<Array<{ name?: string }>>([]);
    const [providers, setProviders] = useState<RuntimeProvider[]>([]);
    const [error, setError] = useState('');
    const [testing, setTesting] = useState(false);
    const [connection, setConnection] = useState('Not tested');
    useEffect(() => {
        listCollection('models')
            .then((data) => setModels((data.models || []) as Array<{ name?: string }>))
            .catch((reason: unknown) =>
                setError(reason instanceof Error ? reason.message : 'Model status unavailable'),
            );
        listRuntimeProviders()
            .then(setProviders)
            .catch((reason: unknown) =>
                setError(reason instanceof Error ? reason.message : 'Provider status unavailable'),
            );
    }, []);

    const primaryProvider = providers[0];

    return (
        <WorkspacePage
            description="Runtime provider status is read from the authenticated backend; credentials remain server-side."
            eyebrow="AI control plane"
            icon={<BrainCircuit className="size-6" />}
            title="Model settings"
        >
            <SafetyNotice>
                Local Ollama with Heretic is the deployment default, with no paid cloud fallback. The installed model
                uses schema-validated structured planning through authenticated MCP. Backend adapters validate every
                execution request.
            </SafetyNotice>
            <Button
                disabled={testing}
                onClick={() => {
                    setTesting(true);
                    void request<{ available: boolean; durationMs: number }>('/model-test', {
                        body: '{}',
                        method: 'POST',
                    })
                        .then((result) =>
                            setConnection(
                                `${result.available ? 'Available' : 'Unavailable'} · ${result.durationMs} ms`,
                            ),
                        )
                        .catch(() => setConnection('Connection test failed'))
                        .finally(() => setTesting(false));
                }}
            >
                {' '}
                {testing ? 'Testing bounded inference…' : 'Test model connection'}{' '}
            </Button>
            <p className="text-sm">{connection}</p>
            {error && <p className="text-destructive text-sm">{error}</p>}

            <section className="grid gap-4 sm:grid-cols-3">
                <Card className="border-red-500/15 bg-[linear-gradient(180deg,rgba(17,21,32,0.96),rgba(11,15,22,0.92))]">
                    <CardHeader className="pb-2">
                        <CardDescription>Configured providers</CardDescription>
                        <CardTitle className="text-3xl text-white">{providers.length}</CardTitle>
                    </CardHeader>
                    <CardContent className="text-muted-foreground text-xs">
                        Runtime endpoints reported by the backend.
                    </CardContent>
                </Card>
                <Card className="border-red-500/15 bg-[linear-gradient(180deg,rgba(17,21,32,0.96),rgba(11,15,22,0.92))]">
                    <CardHeader className="pb-2">
                        <CardDescription>Workspace models</CardDescription>
                        <CardTitle className="text-3xl text-white">{models.length}</CardTitle>
                    </CardHeader>
                    <CardContent className="text-muted-foreground text-xs">
                        Operator-configured assessment model and backend connection settings.
                    </CardContent>
                </Card>
                <Card className="border-red-500/15 bg-[linear-gradient(180deg,rgba(17,21,32,0.96),rgba(11,15,22,0.92))]">
                    <CardHeader className="pb-2">
                        <CardDescription>Default model</CardDescription>
                        <CardTitle className="text-xl text-white">
                            {models[0]?.name || primaryProvider?.defaultModel || 'unset'}
                        </CardTitle>
                    </CardHeader>
                    <CardContent className="text-muted-foreground text-xs">
                        Current default selection from the active provider.
                    </CardContent>
                </Card>
            </section>

            <Card className="border-red-500/15 bg-[linear-gradient(180deg,rgba(17,21,32,0.96),rgba(11,15,22,0.92))]">
                <CardHeader>
                    <CardTitle className="flex items-center gap-2 text-white">
                        <ServerCog className="size-4 text-red-300" /> Provider status
                    </CardTitle>
                    <CardDescription>
                        {providers.length} configured runtime provider(s); {models.length} configured assessment model
                        record(s)
                    </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                    {providers.length ? (
                        providers.map((provider) => (
                            <div
                                className="rounded-2xl border border-red-500/10 bg-[#0b0f16] p-4"
                                key={provider.name}
                            >
                                <div className="mb-3 flex items-center justify-between gap-3">
                                    <div>
                                        <p className="text-lg font-semibold text-white">{provider.name}</p>
                                        <p className="text-muted-foreground text-xs tracking-[0.18em] uppercase">
                                            {provider.type}
                                        </p>
                                    </div>
                                    <Badge
                                        className="border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                                        variant="outline"
                                    >
                                        configured; health unverified
                                    </Badge>
                                </div>
                                <div className="grid gap-3 md:grid-cols-2">
                                    <div className="rounded-xl border border-red-500/10 bg-black/10 p-3">
                                        <p className="text-muted-foreground text-[10px] tracking-[0.18em] uppercase">
                                            Default model
                                        </p>
                                        <p className="mt-2 text-sm font-medium text-slate-100">
                                            {provider.defaultModel || 'Not configured'}
                                        </p>
                                    </div>
                                    <div className="rounded-xl border border-red-500/10 bg-black/10 p-3">
                                        <p className="text-muted-foreground text-[10px] tracking-[0.18em] uppercase">
                                            Model count
                                        </p>
                                        <p className="mt-2 text-sm font-medium text-slate-100">
                                            {provider.models.length}
                                        </p>
                                    </div>
                                </div>
                                {provider.models.length ? (
                                    <div className="mt-4 flex flex-wrap gap-2">
                                        {provider.models.map((model) => (
                                            <Badge
                                                className="border-red-500/15 bg-red-500/5 text-red-100"
                                                key={model.name}
                                                variant="secondary"
                                            >
                                                {model.name}
                                            </Badge>
                                        ))}
                                    </div>
                                ) : (
                                    <p className="text-muted-foreground mt-4 text-sm">
                                        No models reported for this provider.
                                    </p>
                                )}
                            </div>
                        ))
                    ) : (
                        <div className="flex items-center gap-2 rounded-xl border border-slate-500/20 bg-slate-500/5 p-4 text-slate-200">
                            <CircleOff className="size-4 text-slate-300" />
                            <span>Provider health has not been verified.</span>
                        </div>
                    )}
                </CardContent>
            </Card>
        </WorkspacePage>
    );
}
