import { useState } from 'react';

import type { TerminalLogFragmentFragment } from '@/graphql/types';

import { Button } from '@/components/ui/button';
import { TerminalLogType } from '@/graphql/types';
import { cn } from '@/lib/utils';

const EVENT_LABELS: Record<TerminalLogType, string> = {
    [TerminalLogType.Stderr]: 'STDERR',
    [TerminalLogType.Stdin]: 'COMMAND',
    [TerminalLogType.Stdout]: 'STDOUT',
};

export default function TerminalLiveEvents({ logs }: { logs: TerminalLogFragmentFragment[] }) {
    const [limit, setLimit] = useState(24);
    const visibleLogs = logs.slice(-limit).reverse();

    return (
        <details className="rounded-lg border border-slate-700/60 bg-slate-950/60 text-xs text-slate-300">
            <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-3 py-2 font-mono [&::-webkit-details-marker]:hidden">
                <span>Live backend events · {logs.length} total</span>
                <span className="text-[10px] tracking-[0.16em] text-cyan-300 uppercase">stdin · stdout · stderr</span>
            </summary>
            <div
                aria-live="polite"
                className="max-h-64 overflow-y-auto border-t border-slate-700/60"
            >
                <p className="px-3 py-2 text-slate-500">
                    Newest first · control characters escaped; full rendering above.
                </p>
                {!visibleLogs.length ? (
                    <p className="px-3 py-4 font-mono text-slate-500">Waiting for backend PTY events…</p>
                ) : (
                    <ol className="divide-y divide-slate-800/80">
                        {visibleLogs.map((log) => (
                            <li
                                className="grid gap-2 px-3 py-2 sm:grid-cols-[auto_auto_minmax(0,1fr)] sm:items-start"
                                key={log.id}
                            >
                                <time
                                    className="font-mono text-[10px] text-slate-500"
                                    dateTime={log.createdAt}
                                    title={log.createdAt}
                                >
                                    {formatEventTime(log.createdAt)}
                                </time>
                                <span
                                    className={cn(
                                        'w-fit rounded border px-1.5 py-0.5 font-mono text-[10px] tracking-wide',
                                        log.type === TerminalLogType.Stdin && 'border-cyan-700/70 text-cyan-300',
                                        log.type === TerminalLogType.Stdout && 'border-emerald-700/70 text-emerald-300',
                                        log.type === TerminalLogType.Stderr && 'border-red-700/70 text-red-300',
                                    )}
                                >
                                    {EVENT_LABELS[log.type] ?? log.type}
                                </span>
                                <div className="min-w-0">
                                    <pre className="overflow-x-auto font-mono text-[11px] leading-5 break-words whitespace-pre-wrap text-slate-200">
                                        {JSON.stringify(log.text).slice(1, -1) || ' '}
                                    </pre>
                                    {(log.taskId || log.subtaskId) && (
                                        <p className="mt-1 font-mono text-[10px] text-slate-500">
                                            {log.taskId ? `task:${log.taskId}` : 'flow'}
                                            {log.subtaskId ? ` · subtask:${log.subtaskId}` : ''}
                                        </p>
                                    )}
                                </div>
                            </li>
                        ))}
                    </ol>
                )}
                {logs.length > limit && (
                    <Button
                        className="m-3"
                        onClick={() => setLimit((count) => count + 100)}
                        size="sm"
                        variant="outline"
                    >
                        Show older events
                    </Button>
                )}
            </div>
        </details>
    );
}

function formatEventTime(value: string): string {
    const date = new Date(value);

    return Number.isNaN(date.getTime()) ? 'time-unavailable' : date.toISOString();
}
