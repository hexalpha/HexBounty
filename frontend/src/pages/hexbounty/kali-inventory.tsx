import { useEffect, useState } from 'react';

import { request } from './hexbounty-api';
type Inventory = {
    actuallyTestedCount?: number;
    categories: string[];
    discoveredExecutableNames: number;
    installedKnownSecurityEntries: number;
    tools: Tool[];
    total: number;
    uniqueExecutablePaths: number;
};
type Tool = {
    category: string;
    description: string;
    executionState: string;
    installed: boolean;
    interfaceTypes: string[];
    lastTestResult?: null | { executionUid: number; exitCode: number; profileId: string; status: string };
    name: string;
    path: null | string;
    privilegeRequirements: string;
    profileIds: string[];
    readinessNote?: string;
    readinessStates?: string[];
    validationState: string;
    version: null | string;
};

export default function KaliInventory() {
    const [data, setData] = useState<Inventory | null>(null);
    const [query, setQuery] = useState('');
    const [category, setCategory] = useState('');
    const [offset, setOffset] = useState(0);
    const [error, setError] = useState('');
    const [categories, setCategories] = useState<string[]>([]);
    const [loading, setLoading] = useState(false);
    useEffect(() => {
        let alive = true;
        const timer = setTimeout(() => {
            setLoading(true);
            setError('');
            void request<Inventory>(
                `/kali/capabilities?${new URLSearchParams({ category, limit: '50', offset: String(offset), query })}`,
            )
                .then((d) => {
                    if (alive) {
                        setData(d);
                        setCategories(d.categories);
                        setError('');
                    }
                })
                .catch((e) => {
                    if (alive) {
                        setData(null);
                        setError(e instanceof Error ? e.message : 'Kali inventory unavailable');
                    }
                })
                .finally(() => { if (alive) { setLoading(false); } });
        }, 250);

        return () => {
            alive = false;
            clearTimeout(timer);
        };
    }, [query, category, offset]);

    return (
        <section
            aria-busy={loading}
            aria-label="Dynamic Kali capabilities"
            className="space-y-3 rounded-xl border border-red-500/20 bg-[#0b0f16] p-4"
        >
            <h2 className="font-semibold text-red-300">Dynamic Kali capabilities</h2>
            <p className="text-sm">
                Discovery grants no execution rights. Installed, reviewed and actually tested are separate states.
            </p>
            {data && (
                <p>
                    {data.discoveredExecutableNames} executable names · {data.uniqueExecutablePaths} unique paths ·{' '}
                    {data.installedKnownSecurityEntries} installed known security entries · {data.total} matching
                    entries · {data.actuallyTestedCount ?? 0} execution-tested paths
                </p>
            )}
            <div className="flex flex-wrap gap-3">
                <label>
                    Search actual host tools
                    <input
                        className="block bg-black p-2"
                        onChange={(e) => {
                            setQuery(e.target.value);
                            setOffset(0);
                        }}
                        value={query}
                    />
                </label>
                <label>
                    Category
                    <select
                        className="block bg-black p-2"
                        onChange={(e) => {
                            setCategory(e.target.value);
                            setOffset(0);
                        }}
                        value={category}
                    >
                        <option value="">All categories</option>
                        {categories.map((c) => (
                            <option key={c}>{c}</option>
                        ))}
                    </select>
                </label>
            </div>
            {loading && <p role="status">Refreshing host inventory; displayed results are from the last successful response.</p>}
            {error && <p role="alert">{error}</p>}
            <div className="grid gap-3 md:grid-cols-2">
                {data?.tools.map((t) => (
                    <article
                        className="rounded border border-red-500/15 p-3"
                        key={t.name}
                    >
                        <h3>
                            {t.name} · {t.installed ? 'INSTALLED' : 'MISSING'}
                        </h3>
                        <p className="font-mono text-xs break-all">
                            {t.path ?? 'No executable'} · {t.version ?? 'Version unknown'}
                        </p>
                        <p>{t.description}</p>
                        {t.readinessStates && <p className="text-xs">Readiness: {t.readinessStates.join(' · ')}. {t.readinessNote || 'Connection requires its own test.'}</p>}
                        <p className="text-xs">
                            {t.category} · {t.interfaceTypes.join(' / ')} · {t.executionState}
                        </p>
                        <p className="text-xs">
                            {t.privilegeRequirements} · {t.validationState} · {t.profileIds.join(', ')}
                        </p>
                        {t.lastTestResult && <p className="text-xs">Last actual profile: {t.lastTestResult.profileId} · {t.lastTestResult.status} · exit {t.lastTestResult.exitCode} · UID {t.lastTestResult.executionUid}. This tests the profile only.</p>}
                    </article>
                ))}
            </div>
            <div className="flex gap-4">
                <button
                    disabled={loading || offset === 0}
                    onClick={() => setOffset(Math.max(0, offset - 50))}
                >
                    Previous tools
                </button>
                <button
                    disabled={loading || !data || offset + 50 >= data.total}
                    onClick={() => setOffset(offset + 50)}
                >
                    Next tools
                </button>
            </div>
        </section>
    );
}
