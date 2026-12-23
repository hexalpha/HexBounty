import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';

import { type ApiRun, listRuns, request } from './hexbounty-api';

type Application = { capabilities: string[]; configured: boolean; diagnostic: string; id: string; installed: boolean; name: string; path: null | string; version?: null | string };
type Receipt = { application: string; diagnostic?: string; result?: Record<string, unknown>; sha256: string; status: string; testedAt: number };
type Snapshot = { applications: Application[]; history: Receipt[]; host?: { effectiveUid: number; transport: string } };

export default function ApplicationControlCenter() {
    const [runs, setRuns] = useState<ApiRun[]>([]);
    const [runId, setRunId] = useState('');
    const [snapshot, setSnapshot] = useState<null | Snapshot>(null);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const [reportId, setReportId] = useState('');
    const [selected, setSelected] = useState<null | Receipt>(null);
    const generation = useRef(0);
    const refreshSequence = useRef(0);
    const invalidate = useCallback(() => { generation.current++; }, []);
    useEffect(() => {
        let alive = true;
        void listRuns().then((r) => { if (alive) { setRuns(r.runs || []); } }).catch(() => { if (alive) { setError('Run inventory unavailable'); } });

        return () => { alive = false; };
    }, []);
    const call = useCallback(<T,>(operation: string, application?: string, parameters?: Record<string, unknown>) => request<T>(`/runs/${encodeURIComponent(runId)}/operator-terminal`, { body: JSON.stringify({ action: 'control-center', application, operation, parameters }), method: 'POST' }), [runId]);
    const refresh = useCallback(async () => {
        const current = generation.current;
        const sequence = ++refreshSequence.current;

        try { const data = await call<Snapshot>('status');

 if (current === generation.current && sequence === refreshSequence.current) { setSnapshot(data); setError(''); } }
        catch { if (current === generation.current && sequence === refreshSequence.current) { setSnapshot(null); setError('Control center unavailable. Check the authenticated host connection.'); } }
    }, [call]);
    useEffect(() => {
        invalidate();

        if (!runId) { return; }

        const initial = setTimeout(() => void refresh(), 0);
        const timer = setInterval(() => void refresh(), 15000);

        return () => { invalidate(); clearTimeout(initial); clearInterval(timer); };
    }, [runId, refresh, invalidate]);

    async function test(application: string) {
        const current = generation.current;
        setBusy(true);
        setSelected(null);
        setReportId('');
        setError('');

        try { const receipt = await call<Receipt>('test', application);

 if (current === generation.current) { setSelected(receipt); setReportId(''); await refresh(); } }
        catch { if (current === generation.current) { setError('Test outcome unavailable. Inspect history before retrying.'); } }
        finally { setBusy(false); }
    }

    return <section aria-label="Application control center" className="space-y-4 rounded-xl border border-red-500/20 bg-[#0b0f16] p-5">
        <h2 className="text-xl font-semibold text-red-300">Application control center</h2>
        <p className="text-sm text-slate-300">Select a run to inspect operator integrations and retained connection receipts. Connection tests perform local metadata operations.</p>
        <label className="block text-sm">Run context <select aria-label="Application run context" className="ml-3 max-w-full rounded border border-red-500/30 bg-black p-2" disabled={busy} onChange={(e) => { invalidate(); setSnapshot(null); setSelected(null); setReportId(''); setError(''); setRunId(e.target.value); }} value={runId}>
            <option value="">Choose a run</option>{runs.map((r) => <option key={r.id} value={r.id}>{r.program} · {r.id.slice(0, 8)}</option>)}
        </select></label>
        {error && <p className="text-red-300" role="alert">{error}</p>}
        {runId && <div className="flex gap-4 text-sm"><button disabled={busy} onClick={() => void refresh()}>Reconnect / refresh</button><Link to={`/runs/${runId}`}>Open run workspace, terminal and evidence</Link></div>}
        {snapshot?.host && <p className="text-sm text-slate-300">Last authenticated MCP response · host UID {snapshot.host.effectiveUid}. Test Kali CLI to verify the separate AI worker.</p>}
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">{snapshot?.applications.map((a) => {
            const latest = snapshot.history.find((h) => h.application === a.id);
            const successful = snapshot.history.find((h) => h.application === a.id && h.status === 'passed');

            return <article className="space-y-2 rounded-lg border border-red-500/15 p-4" key={a.id}>
                <h3 className="font-semibold text-white">{a.name}</h3>
                <p className="text-sm">{a.installed ? 'Installed' : 'Executable not detected'} · {latest ? `Last test ${latest.status}` : 'Connection not tested'}</p>
                <p className="text-xs text-slate-400">{a.version || 'Version unavailable'} · {a.path || 'No executable path'} · {a.configured ? 'API configured' : 'No API configuration'}</p>
                <ul className="list-inside list-disc text-sm">{a.capabilities.map((c) => <li key={c}>{c}</li>)}</ul>
                <p className="text-xs text-slate-400">{a.diagnostic}</p>
                <p className="text-xs">Permission: operator credential and existing scoped workflow. Last retained success: {successful ? new Date(successful.testedAt * 1000).toLocaleString() : 'none'}.</p>
                {latest?.diagnostic && <p className="text-xs text-red-300">{latest.diagnostic}</p>}
                {a.id !== 'browser' && <button className="rounded border border-red-500/30 px-3 py-1 text-sm text-red-200 disabled:opacity-50" disabled={busy} onClick={() => void test(a.id)}>Test {a.name} connection</button>}
                {a.id === 'browser' && <p className="text-xs">Use the scoped browser controls in the run workspace.</p>}
            </article>;
        })}</div>
        {!!snapshot?.history.length && <div><h3 className="font-semibold">Connection history</h3><div className="max-h-48 overflow-auto">{snapshot.history.map((h) => <button className="block text-left text-sm" disabled={busy} key={h.sha256} onClick={() => { setSelected(h); setReportId(''); }}>{new Date(h.testedAt * 1000).toLocaleString()} · {h.application} · {h.status}</button>)}</div></div>}
        {selected && <button disabled={busy} onClick={() => { const current = generation.current; setBusy(true); void call<{ id: string }>('report', undefined, { sha256: selected.sha256 }).then((r) => { if (current === generation.current) { setReportId(r.id); } }).catch(() => { if (current === generation.current) { setError('Evidence report unavailable; no connection test was repeated.'); } }).finally(() => setBusy(false)); }}>Persist selected receipt and create report</button>}
        {reportId && <p>Report {reportId} · {['json', 'markdown', 'html'].map((format) => <a className="mr-3 underline" href={`/api/v1/hex/workspace/reports/${reportId}/export/${format}`} key={format}>{format}</a>)}</p>}
        {selected && <details open><summary>Connection receipt · {selected.status}</summary><pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all text-xs">{JSON.stringify(selected, null, 2)}</pre></details>}
    </section>;
}
