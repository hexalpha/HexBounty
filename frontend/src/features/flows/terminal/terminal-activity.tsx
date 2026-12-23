import type { TaskFragmentFragment, TerminalLogFragmentFragment } from '@/graphql/types';

import { StatusType } from '@/graphql/types';
import { cn } from '@/lib/utils';

export default function TerminalActivity({
    logs,
    tasks,
}: {
    logs: TerminalLogFragmentFragment[];
    tasks: TaskFragmentFragment[];
}) {
    const steps = tasks.flatMap((task) => task.subtasks ?? []);
    const finished = steps.filter((step) => step.status === StatusType.Finished).length;

    return (
        <details className="rounded-lg border border-slate-700/60 bg-slate-950/40 text-xs text-slate-300">
            <summary className="cursor-pointer px-3 py-2 font-mono">
                Assessment activity · {steps.length ? `${finished}/${steps.length} steps finished` : 'No steps yet'}
            </summary>
            <div className="max-h-44 space-y-3 overflow-y-auto border-t border-slate-700/60 p-3">
                {!tasks.length && <p>Waiting for the backend to create tasks. No assessment result is available.</p>}
                {tasks.map((task) => (
                    <div key={task.id}>
                        <p className="mb-2 font-medium break-words text-slate-100">
                            {task.title} <span className="font-mono text-slate-400">[{task.status}]</span>
                        </p>
                        <ol className="space-y-2 border-l border-slate-700 pl-3">
                            {task.subtasks?.map((step, index) => (
                                <li
                                    className="flex items-start gap-2"
                                    key={step.id}
                                >
                                    <span className="font-mono text-slate-500">{index + 1}.</span>
                                    <span className="min-w-0 flex-1 break-words">{step.title}</span>
                                    <span
                                        className={cn(
                                            'shrink-0 rounded border px-1.5 font-mono',
                                            step.status === StatusType.Finished &&
                                                'border-emerald-700 text-emerald-300',
                                            step.status === StatusType.Failed && 'border-red-800 text-red-300',
                                            step.status === StatusType.Running && 'border-cyan-700 text-cyan-300',
                                        )}
                                    >
                                        {step.status}
                                    </span>
                                </li>
                            ))}
                        </ol>
                    </div>
                ))}
                {!!logs.length && (
                    <div className="border-t border-slate-700/60 pt-3">
                        <p className="mb-2 font-medium text-slate-100">Latest terminal events</p>
                        <ol className="space-y-1 font-mono text-[11px] text-slate-400">
                            {logs.slice(-8).map((log) => (
                                <li
                                    className="flex gap-2"
                                    key={log.id}
                                >
                                    <time dateTime={log.createdAt}>{formatEventTime(log.createdAt)}</time>
                                    <span>{log.type}</span>
                                    <span>task:{log.taskId ?? 'flow'}</span>
                                </li>
                            ))}
                        </ol>
                    </div>
                )}
            </div>
        </details>
    );
}

function formatEventTime(value: string): string {
    const date = new Date(value);

    return Number.isNaN(date.getTime()) ? 'time-unavailable' : date.toISOString();
}
