import { useCallback, useEffect, useState } from 'react';

import Terminal from '@/components/shared/terminal/terminal';

import { request } from './hexbounty-api';

type Session = {
    cwd: string;
    exitCode: null | number;
    id: string;
    inputHidden?: boolean;
    ownerId: number;
    process: { pid: number; processGroup: number };
    role: string;
    status: string;
    terminationReason: null | string;
};

export default function OperatorTerminal({ runId }: { runId: string }) {
    const [open, setOpen] = useState(false);
    const [consent, setConsent] = useState(false);
    const [sessions, setSessions] = useState<Session[]>([]);
    const [selected, setSelected] = useState('');
    const [output, setOutput] = useState('');
    const [session, setSession] = useState<null | Session>(null);
    const [input, setInput] = useState('');
    const [error, setError] = useState('');
    const [cols, setCols] = useState(100);
    const [rows, setRows] = useState(28);
    const [reportId, setReportId] = useState('');
    const [interfaces, setInterfaces] = useState('');
    const [history, setHistory] = useState<string[]>([]);
    const call = useCallback(
        <T,>(args: Record<string, unknown>) =>
            request<T>(`/runs/${runId}/operator-terminal`, { body: JSON.stringify(args), method: 'POST' }),
        [runId],
    );
    const refresh = useCallback(async () => {
        try {
            const data = await call<{ sessions: Session[] }>({ action: 'list' });
            setSessions(data.sessions);
            setError('');
        } catch (e) {
            setError(e instanceof Error ? e.message : 'Terminal unavailable');
        }
    }, [call]);
    useEffect(() => {
        if (!open) {
            return;
        }

        const timer = setTimeout(() => void refresh(), 0);

        return () => clearTimeout(timer);
    }, [open, refresh]);
    useEffect(() => {
        if (!open || !selected) {
            return;
        }

        let alive = true;

        const read = async () => {
            try {
                const data = await call<{ output: string; session: Session }>({ action: 'read', sessionId: selected });

                if (alive) {
                    setOutput(data.output);
                    setSession(data.session);
                    setError('');
                }
            } catch (e) {
                if (alive) {
                    setError(e instanceof Error ? e.message : 'Connection lost; reconnect reads the same session.');
                }
            }
        };

        void read();
        const timer = setInterval(() => void read(), 1000);

        return () => {
            alive = false;
            clearInterval(timer);
        };
    }, [open, selected, call]);

    async function action(args: Record<string, unknown>) {
        try {
            await call(args);
            setError('');
            await refresh();
        } catch (e) {
            setError(
                e instanceof Error
                    ? e.message
                    : 'Operator request failed; uncertain input is never retried automatically.',
            );
        }
    }

    async function create() {
        try {
            const s = await call<Session>({ action: 'create', cols, consent, rows, timeoutSeconds: 300 });
            setSelected(s.id);
            setSession(s);
            setOutput('');
            await refresh();
        } catch (e) {
            setError(e instanceof Error ? e.message : 'Terminal unavailable');
        }
    }

    async function send(data: string) {
        await action({ action: 'input', data, nonce: crypto.randomUUID(), sessionId: selected });
    }

    return (
        <section
            aria-label="Operator Kali terminal"
            className="rounded-xl border border-red-500/20 bg-[#0b0f16] p-4"
        >
            <button
                className="font-semibold text-red-300"
                onClick={() => setOpen(!open)}
                type="button"
            >
                {open ? 'Hide' : 'Open'} operator Kali terminal
            </button>
            {open && (
                <div className="mt-4 space-y-3">
                    <p className="text-sm">
                        Bounded diagnostics only · separate credential · real host PTY. Authentication input and sudo
                        are unavailable here; use the separate HTTPS native terminal. Heretic cannot access this shell.
                        Network sockets are denied; use approved typed adapters for target traffic. Writes are confined
                        to the private session workspace. Session lifetime: 5 minutes.
                    </p>
                    <div className="flex flex-wrap gap-3">
                        <button
                            onClick={() => {
                                void call({ action: 'applications' })
                                    .then((r) => setInterfaces(JSON.stringify(r, null, 2)))
                                    .catch((e) => setError(String(e)));
                            }}
                        >
                            Refresh application connections
                        </button>
                        <button
                            onClick={() => {
                                void call({
                                    action: 'bridge',
                                    application: 'metasploit',
                                    operation: 'options',
                                    parameters: {},
                                })
                                    .then((r) => setInterfaces(JSON.stringify(r, null, 2)))
                                    .catch((e) => setError(String(e)));
                            }}
                        >
                            Inspect read-only HTTP module options
                        </button>
                    </div>
                    {interfaces && (
                        <pre className="max-h-60 overflow-auto text-xs whitespace-pre-wrap">{interfaces}</pre>
                    )}
                    <label className="block">
                        <input
                            checked={consent}
                            onChange={(e) => setConsent(e.target.checked)}
                            type="checkbox"
                        />{' '}
                        I authorize this bounded operator shell under my account
                    </label>
                    <div className="flex flex-wrap gap-3">
                        <button
                            disabled={!consent}
                            onClick={() => void create()}
                        >
                            New PTY tab
                        </button>
                        <button onClick={() => void refresh()}>Reconnect / refresh sessions</button>
                    </div>
                    <div
                        aria-label="Kali PTY sessions"
                        className="flex flex-wrap gap-3"
                        role="tablist"
                    >
                        {sessions.map((s) => (
                            <button
                                aria-selected={selected === s.id}
                                key={s.id}
                                onClick={() => {
                                    setSelected(s.id);
                                    setSession(s);
                                    setOutput('');
                                }}
                                role="tab"
                            >
                                {s.id.slice(0, 8)} · {s.status}
                            </button>
                        ))}
                    </div>
                    {error && (
                        <p
                            className="text-red-300"
                            role="alert"
                        >
                            {error}
                        </p>
                    )}
                    {selected && (
                        <>
                            <p className="text-xs break-all">
                                Session {selected} · owner {session?.ownerId} · {session?.role} · {session?.status} ·
                                PID {session?.process.pid} / PGID {session?.process.processGroup} · {session?.cwd} ·
                                exit {session?.exitCode ?? 'pending'} · {session?.terminationReason}
                            </p>
                            <Terminal
                                appearance="kali"
                                className="h-80"
                                logs={[output]}
                                rawStream
                            />
                            <form
                                className="flex flex-wrap gap-2"
                                onSubmit={(e) => {
                                    e.preventDefault();
                                    setHistory((h) => [...h.slice(-19), input]);
                                    void send(input + '\n');
                                    setInput('');
                                }}
                            >
                                <label className="grow">
                                    Terminal stdin
                                    <input
                                        aria-label="Terminal stdin"
                                        className="w-full bg-black p-2 font-mono"
                                        disabled={session?.status !== 'running' || session?.inputHidden}
                                        onChange={(e) => setInput(e.target.value)}
                                        value={input}
                                    />
                                </label>
                                <button disabled={session?.status !== 'running' || session?.inputHidden}>
                                    Send Enter
                                </button>
                                <button
                                    disabled={session?.status !== 'running'}
                                    onClick={() => void send('\u0003')}
                                    type="button"
                                >
                                    Interrupt Ctrl-C
                                </button>
                                <button
                                    disabled={session?.status !== 'running'}
                                    onClick={() => void action({ action: 'cancel', sessionId: selected })}
                                    type="button"
                                >
                                    Cancel session
                                </button>
                            </form>
                            <div className="flex gap-3">
                                <label>
                                    Columns
                                    <input
                                        aria-label="Terminal columns"
                                        max={300}
                                        min={20}
                                        onChange={(e) => setCols(Number(e.target.value))}
                                        type="number"
                                        value={cols}
                                    />
                                </label>
                                <label>
                                    Rows
                                    <input
                                        aria-label="Terminal rows"
                                        max={100}
                                        min={5}
                                        onChange={(e) => setRows(Number(e.target.value))}
                                        type="number"
                                        value={rows}
                                    />
                                </label>
                                <button
                                    disabled={session?.status !== 'running'}
                                    onClick={() => void action({ action: 'resize', cols, rows, sessionId: selected })}
                                >
                                    Resize PTY
                                </button>
                            </div>
                            <button
                                disabled={session?.status === 'running'}
                                onClick={() => {
                                    void call<{ id: string }>({ action: 'report', sessionId: selected })
                                        .then((r) => setReportId(r.id))
                                        .catch((e) => setError(String(e)));
                                }}
                            >
                                Persist terminal evidence and report
                            </button>
                            {reportId && <p>Persisted report: {reportId}</p>}
                            <details>
                                <summary>Current page input history (not sent to AI)</summary>
                                {history.map((h, i) => (
                                    <pre key={i}>{h}</pre>
                                ))}
                            </details>
                        </>
                    )}
                </div>
            )}
        </section>
    );
}
