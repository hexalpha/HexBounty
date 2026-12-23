import { ArrowUp, Bot, CheckCircle2, Circle, FileText, LoaderCircle, TriangleAlert } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';

import type { ApiEvent } from '@/pages/hexbounty/hexbounty-api';

import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/textarea';

import { api, refreshHistory } from './api';

export type WorkThread = { messages: Message[]; session: { instruction: string; scopeId: string; status: string } };
type Message = { action: string; content: string; createdAt: string; id: string; role: string; status: string };
import { operationSummary, toolName, workProgress, type WorkOperation as Operation } from './work-progress';
const controlLabels: Record<string, string> = {
    pause: 'Pause task',
    prepare: 'Prepare task',
    resume: 'Resume task',
    start: 'Start task',
    stop: 'Stop task',
};
function ToolActivity({ op }: { op: Operation }) {
    const running=op.status==='running';
    const complete=op.status==='complete';
    const queued=['proposed','approved'].includes(op.status);
    return <article aria-label={`${toolName(op.tool)} ${op.status}`} className="rounded-xl border border-white/10 px-4 py-3">
        <div className="flex items-center gap-3">
            {running?<LoaderCircle className="size-4 animate-spin text-red-300"/>:complete?<CheckCircle2 className="size-4 text-emerald-400"/>:queued?<Circle className="size-4 text-slate-500"/>:<TriangleAlert className="size-4 text-amber-400"/>}
            <span className="text-sm font-medium text-slate-200">{toolName(op.tool)}</span>
            <span className="ml-auto text-xs text-slate-400">{running?'Running now':complete?'Completed':queued?'Queued':op.status.replaceAll('_',' ')}</span>
            {op.result?.durationMs!==undefined && <span className="text-xs text-slate-500">{(op.result.durationMs/1000).toFixed(1)}s</span>}
            {running && op.processReceipt?.pid && <span className="text-xs text-slate-500">PID {op.processReceipt.pid}</span>}
        </div>
        <ul className="mt-2 space-y-1 pl-7 text-xs leading-5 text-slate-400">{operationSummary(op).map((line)=><li key={line}>{line}</li>)}</ul>
        {running && <pre aria-label="Running command" className="mt-2 overflow-x-auto rounded bg-black/20 p-2 text-xs text-slate-400">$ {op.argv.join(' ')}</pre>}
        <details className="mt-2 pl-7 text-xs text-slate-500">
            <summary className="cursor-pointer">Command & output</summary>
            <pre aria-label="Command preview" className="mt-2 max-h-32 overflow-auto break-all whitespace-pre-wrap rounded bg-black/20 p-3">$ {op.argv.join(' ')}</pre>
            <p className="my-2">{op.result?.workerUid!==undefined?`AI worker UID ${op.result.workerUid}`:op.result?.effectiveUid!==undefined?`Host UID ${op.result.effectiveUid}`:'Execution receipt pending'}{op.result?.exitCode!==undefined?` · Exit ${op.result.exitCode}`:''}</p>
            <pre className="max-h-48 overflow-auto rounded bg-black/20 p-3 whitespace-pre-wrap break-all">{op.result?.dedicatedWorker?.stdout || op.result?.stdout || 'No recorded output yet.'}{op.result?.stderr && '\n'+op.result.stderr}</pre>
            {op.result?.evidenceId && <p className="mt-2 break-all">Evidence: {op.result.evidenceId}</p>}
        </details>
    </article>;
}

export default function WorkConversation({
    events,
    objective,
    onDetails,
    onRefresh,
    operations,
    reportId,
    runId,
    status,
    thread,
    canStart = true,
    lastSync,
    now,
}: {
    canStart?: boolean;
    lastSync?: number;
    now?: number;
    events: ApiEvent[];
    objective: string;
    onDetails: (section: string) => void;
    onRefresh: () => Promise<void>;
    operations: Operation[];
    reportId?: string;
    runId: string;
    status: string;
    thread?: WorkThread;
}) {
    const [draft, setDraft] = useState(''),
        [error, setError] = useState(''),
        [sending, setSending] = useState(false);
    const bottom = useRef<HTMLDivElement>(null);
    const followActivity = useRef(true);
    const lastMessage = thread?.messages.at(-1)?.content;
    const activityState = operations.map((op) => op.id + ':' + op.status).join(',');
    useEffect(() => {
        if (followActivity.current) bottom.current?.scrollIntoView?.({ block: 'nearest' });
    }, [activityState, lastMessage]);
    const recent = events.filter((e) => ['agent', 'audit', 'execution', 'intake', 'report'].includes(e.eventType));
    const progress = workProgress(status, operations, lastSync, now);
    const working=progress.working;

    const send = async (content = draft, action = 'message') => {
        if (!content.trim() && action === 'message') {
            return;
        }

        setSending(true);
        setError('');

        try {
            await api(`/runs/${runId}/work/agent`, {
                body: JSON.stringify({ action, content, nonce: crypto.randomUUID() }),
                method: 'POST',
            });
            setDraft('');
            await onRefresh();
            refreshHistory();

            if (/show.*browser/i.test(content)) {
                onDetails('browser');
            }
        } catch (e) {
            setError((e as Error).message);
        } finally {
            setSending(false);
        }
    };

    return (
        <section
            aria-label="Work agent conversation"
            className="hex-agent-workspace flex min-h-0 flex-1 flex-col"
        >
            <div className="shrink-0 mb-2 rounded-xl border border-white/10 bg-[#16161c] p-4" aria-label="Live work status" role="status">
                <div className="flex items-center gap-3">
                    {working?<LoaderCircle className="size-5 animate-spin text-red-300"/>:progress.tone==='success'?<CheckCircle2 className="size-5 text-emerald-400"/>:progress.tone==='warning'?<TriangleAlert className="size-5 text-amber-400"/>:<Circle className="size-5 text-slate-500"/>}
                    <div className="min-w-0 flex-1"><p className="text-sm font-medium text-slate-100">{progress.label}</p><p className="mt-1 text-xs text-slate-400">{progress.detail}</p></div>
                    {lastSync && <span className="text-[10px] text-slate-500">Updated {Math.max(0,Math.floor(((now || Date.now())-lastSync)/1000))}s ago</span>}
                </div>
            </div>
            <div className="mb-2 flex shrink-0 items-center gap-2 text-xs">
                {canStart && !thread?.session.status && <button className="hex-small-button" onClick={()=>void send('', 'start')}>Continue authorized task</button>}
                <button className="hex-small-button" onClick={()=>onDetails('tools')}>Details</button>
                {!!operations.length && <button className="hex-small-button" onClick={()=>bottom.current?.scrollIntoView({behavior:'smooth',block:'nearest'})}>Latest activity</button>}
                <button className="hex-small-button" onClick={() => onDetails('permissions')}>Permissions</button>
                <details className="relative"><summary className="hex-small-button cursor-pointer">More</summary>
                    <div className="absolute top-9 z-20 flex w-44 flex-col gap-1 rounded-xl border border-white/10 bg-[#202027] p-2 shadow-xl">
                        {[['terminal','Terminal'],['evidence','Evidence'],['browser','Browser']].map(([section,label])=><button className="hex-small-button text-left" key={section} onClick={()=>onDetails(section!)}>{label}</button>)}
                    </div>
                </details>
                {reportId && <a className="hex-small-button ml-auto" href={'/reports/'+reportId}><FileText className="mr-1 inline size-3"/>Report</a>}
            </div>
            <div
                className="min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain pr-1"
                onScroll={(event) => {
                    const panel = event.currentTarget;
                    followActivity.current = panel.scrollHeight - panel.scrollTop - panel.clientHeight < 72;
                }}

            >
                <article className="ml-6 rounded-2xl border border-white/5 bg-white/5 px-5 py-4 sm:ml-16">
                    <p className="mb-2 text-[10px] tracking-widest text-slate-500 uppercase">Your task</p>
                    <p className="text-sm leading-7 whitespace-pre-wrap">{objective}</p>
                </article>
                {thread?.messages.filter((m) => m.role === 'user' || !['process','phase','coverage','start'].includes(m.action)).map((m) => (
                    <article
                        className={
                            m.role === 'user'
                                ? 'ml-6 rounded-2xl border border-white/5 bg-white/5 px-5 py-4 sm:ml-16'
                                : 'flex gap-3'
                        }
                        key={m.id}
                    >
                        {m.role !== 'user' && <Bot className="mt-1 size-5 shrink-0 text-red-300" />}
                        <div className="min-w-0">
                            <p className="text-sm leading-7 whitespace-pre-wrap text-slate-300">
                                {m.content ||
                                    (m.role === 'user'
                                        ? controlLabels[m.action] || m.action
                                        : 'Heretic is preparing an explanation…')}
                            </p>
                            <p className="mt-1 text-[10px] text-slate-600">
                                {m.role === 'user' ? 'You' : 'HexBounty'}{m.status === 'streaming' ? ' · Writing…' : ''}
                            </p>
                        </div>
                    </article>
                ))}
                {!!operations.length && <section aria-label="Tool activity" className="space-y-2">
                    <p className="mb-3 text-xs text-slate-500">Tools · {operations.filter((op)=>op.status==='complete').length} completed / {operations.length} recorded</p>
                    {operations.map((op)=><ToolActivity key={op.id} op={op}/>)}
                </section>}
                <details className="text-xs text-slate-500"><summary className="cursor-pointer">Event log</summary><ol aria-label="Persisted agent activity" className="mt-3 space-y-2">{recent.slice(-18).map((event)=><li key={event.sequence}>{event.message}</li>)}</ol></details>
                <div ref={bottom} />
            </div>
            <div className="hex-composer my-3 shrink-0 p-3">
                <Textarea
                    aria-label="Work instruction"
                    className="min-h-12 max-h-28 resize-none border-0 bg-transparent shadow-none focus-visible:ring-0"
                    maxLength={1000}
                    onChange={(e) => setDraft(e.target.value)}
                    onKeyDown={(e) => {
                        if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
                            e.preventDefault();
                            void send();
                        }
                    }}
                    placeholder="Ask about this task…"
                    value={draft}
                />
                <div className="mt-2 flex items-center justify-between gap-3">
                    <span className="text-[10px] leading-5 text-slate-500">
                        
                    </span>
                    <Button
                        aria-label="Send Work instruction"
                        disabled={sending || !draft.trim()}
                        onClick={() => void send()}
                        size="icon"
                    >
                        {sending ? <LoaderCircle className="size-4 animate-spin" /> : <ArrowUp className="size-4" />}
                    </Button>
                </div>
            </div>
            {error && (
                <p
                    className="mt-3 text-xs text-red-300"
                    role="alert"
                >
                    {error}
                </p>
            )}
        </section>
    );
}
