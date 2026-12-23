import { Activity, ChartPie } from 'lucide-react';
import { useId } from 'react';

import type { FlowFragmentFragment } from '@/graphql/types';

import { StatusType } from '@/graphql/types';

export function activitySeries(flows: FlowFragmentFragment[], now = new Date()) {
    const today = new Date(now);
    today.setHours(0, 0, 0, 0);

    return Array.from({ length: 7 }, (_, index) => {
        const date = new Date(today);
        date.setDate(today.getDate() - 6 + index);
        const next = new Date(date);
        next.setDate(date.getDate() + 1);
        const count = flows.filter((flow) => {
            const time = Date.parse(flow.updatedAt);

            return time >= date.getTime() && time < next.getTime();
        }).length;

        return { count, label: date.toLocaleDateString('en', { weekday: 'short' }) };
    });
}

export function OperationsVisuals({ flows }: { flows: FlowFragmentFragment[] }) {
    const series = activitySeries(flows);
    const max = Math.max(1, ...series.map((item) => item.count));
    const complete = flows.filter((flow) => flow.status === StatusType.Finished).length;
    const running = flows.filter(
        (flow) => flow.status === StatusType.Running || flow.status === StatusType.Waiting,
    ).length;
    const other = flows.length - complete - running;
    const total = flows.length;
    const completeEnd = total ? (complete / total) * 100 : 0;
    const runningEnd = total ? ((complete + running) / total) * 100 : 0;

    return (
        <section
            aria-label="Workflow charts"
            className="grid gap-4 lg:grid-cols-[1.6fr_1fr]"
        >
            <article className="rounded-xl border border-white/10 bg-[#111722] p-5">
                <div className="flex items-center gap-2 text-sm font-semibold text-white">
                    <Activity className="size-4 text-red-400" /> Workflow activity
                </div>
                <p className="mt-1 text-xs text-slate-400">Tasks last updated per day · 7 days</p>
                <div
                    aria-label={series.map((item) => item.label + ': ' + item.count).join(', ')}
                    className="mt-5 grid h-28 grid-cols-7 items-end gap-2"
                    role="img"
                >
                    {series.map((item, index) => (
                        <div
                            className="flex h-full flex-col items-center justify-end gap-1.5"
                            key={index}
                        >
                            <span className="text-[10px] text-slate-400">{item.count}</span>
                            <div className="flex w-full flex-1 items-end justify-center">
                                <div
                                    className="w-3/5 max-w-10 rounded-t-md border border-red-400/30 bg-gradient-to-t from-[#802039] to-[#ff4963]"
                                    style={{ height: item.count ? Math.max(8, (item.count / max) * 100) + '%' : '2px' }}
                                />
                            </div>
                            <span className="text-[10px] text-slate-400">{item.label}</span>
                        </div>
                    ))}
                </div>
            </article>
            <article className="rounded-xl border border-white/10 bg-[#111722] p-5">
                <div className="flex items-center gap-2 text-sm font-semibold text-white">
                    <ChartPie className="size-4 text-red-400" /> Task status
                </div>
                <p className="mt-1 text-xs text-slate-400">Current distribution · all tasks</p>
                <div className="mt-5 flex flex-wrap items-center gap-5">
                    <div
                        className="grid size-24 shrink-0 place-items-center rounded-full"
                        style={{
                            background: total
                                ? 'conic-gradient(#34d399 0% ' +
                                  completeEnd +
                                  '%, #f43f5e ' +
                                  completeEnd +
                                  '% ' +
                                  runningEnd +
                                  '%, #64748b ' +
                                  runningEnd +
                                  '% 100%)'
                                : '#334155',
                        }}
                    >
                        <div className="grid size-[74px] place-items-center rounded-full bg-[#111722] text-lg font-semibold text-white">
                            {total}
                        </div>
                    </div>
                    <div className="space-y-2 text-xs text-slate-300">
                        {[
                            ['Completed', complete, 'bg-emerald-400'],
                            ['Active', running, 'bg-rose-500'],
                            ['Other', other, 'bg-slate-500'],
                        ].map(([label, count, color]) => (
                            <div
                                className="flex items-center gap-2"
                                key={label}
                            >
                                <span className={'size-2 rounded-full ' + color} /> {label}{' '}
                                <span className="ml-auto font-medium text-white">{count}</span>
                            </div>
                        ))}
                    </div>
                </div>
            </article>
        </section>
    );
}

export function SecurityIllustration() {
    const id = useId().replace(/:/g, '');

    return (
        <svg
            aria-hidden="true"
            className="hex-security-illustration"
            viewBox="0 0 250 164"
        >
            <defs>
                <linearGradient
                    id={id + 'face'}
                    x1="0"
                    x2="1"
                    y1="0"
                    y2="1"
                >
                    <stop stopColor="#ff7584" />
                    <stop
                        offset=".48"
                        stopColor="#e52c48"
                    />
                    <stop
                        offset="1"
                        stopColor="#721527"
                    />
                </linearGradient>
                <linearGradient
                    id={id + 'edge'}
                    x1="0"
                    x2="1"
                    y1="0"
                    y2="1"
                >
                    <stop stopColor="#ffacb5" />
                    <stop
                        offset="1"
                        stopColor="#8e1731"
                    />
                </linearGradient>
                <radialGradient id={id + 'glow'}>
                    <stop
                        stopColor="#ff3755"
                        stopOpacity=".3"
                    />
                    <stop
                        offset="1"
                        stopColor="#ff3755"
                        stopOpacity="0"
                    />
                </radialGradient>
            </defs>
            <ellipse
                cx="127"
                cy="133"
                fill={'url(#' + id + 'glow)'}
                rx="111"
                ry="27"
            />
            <g
                fill="none"
                opacity=".32"
                stroke="#f04a65"
            >
                <ellipse
                    cx="125"
                    cy="127"
                    rx="86"
                    ry="20"
                />
                <ellipse
                    cx="125"
                    cy="127"
                    rx="64"
                    ry="14"
                />
                <path d="M26 112 54 112 74 99 M174 103 195 112 224 112 M45 135 71 135 M179 135 206 135" />
            </g>
            <g className="hex-shield-float">
                <path
                    d="M125 13 176 38 184 46 184 83 154 119 133 132 125 125 165 79 165 43 125 23Z"
                    fill="#73182d"
                />
                <path
                    d="M125 13 176 38 184 46 173 45 125 23 76 45 68 38Z"
                    fill={'url(#' + id + 'edge)'}
                />
                <path
                    d="M68 38 125 13 176 38 176 80 151 112 125 128 96 109 68 79Z"
                    fill={'url(#' + id + 'face)'}
                    stroke="#ff8291"
                    strokeWidth="1.2"
                />
                <path
                    d="M78 45 125 24 166 44 166 77 144 104 125 117 102 102 78 76Z"
                    fill="#351323"
                    stroke="#ff9eaa"
                    strokeOpacity=".7"
                />
                <path
                    d="M125 36 154 50 154 73 139 94 125 104 109 92 90 72 90 50Z"
                    fill="#761c34"
                    stroke="#f86579"
                />
                <path
                    d="m125 45 21 11v16l-11 15-10 8-12-9-15-15V56Z"
                    fill={'url(#' + id + 'face)'}
                />
                <path
                    d="m111 69 10 10 18-20"
                    fill="none"
                    stroke="#ffe2e6"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    strokeWidth="4"
                />
                <path
                    d="M70 42 77 46 M125 16 125 23 M170 42 176 39"
                    stroke="#ffd1d6"
                    strokeOpacity=".7"
                />
            </g>
        </svg>
    );
}
