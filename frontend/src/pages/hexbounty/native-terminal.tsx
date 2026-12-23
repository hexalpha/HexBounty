import { useCallback, useEffect, useRef, useState } from 'react';

import Terminal from '@/components/shared/terminal/terminal';

import { request } from './hexbounty-api';
type NativeSession = {
    cwd: string;
    executionUid: number;
    exitCode: null | number;
    id: string;
    inputHidden: boolean;
    persistentTranscript: false;
    process: { pid: number };
    processes?: Array<{ cwd?: string; effectiveUid: number; name: string; pid: number; privilegeCategory: string }>;
    shell: string;
    status: string;
    terminationReason: string;
};
type Read = {
    gap: boolean;
    offset: number;
    outputBase64: string;
    session: NativeSession;
    transcriptUnavailable: boolean;
};

export default function NativeTerminal({ runId }: { runId: string }) {
    const [consent, setConsent] = useState(false),
        [cwd, setCwd] = useState('/home/hex'),
        [error, setError] = useState(''),
        [logs, setLogs] = useState<string[]>([]),
        [open, setOpen] = useState(false),
        [report, setReport] = useState(''),
        [selected, setSelected] = useState(''),
        [session, setSession] = useState<NativeSession>(),
        [sessions, setSessions] = useState<NativeSession[]>([]),
        [shell, setShell] = useState('bash'),
        [status, setStatus] = useState<{ executionUid: number; noNewPrivileges: number }>(),
        [ttl, setTTL] = useState(3600);
    const cursor = useRef(0),
        decoder = useRef(new TextDecoder()),
        queue = useRef<Array<{ data: string; sid: string }>>([]),
        sending = useRef(false);
    const secure = window.location.protocol === 'https:';
    const call = useCallback(
        <T,>(operation: string, args: Record<string, unknown> = {}) =>
            request<T>(`/runs/${runId}/operator-terminal`, {
                body: JSON.stringify({ action: 'native', operation, ...args }),
                method: 'POST',
            }),
        [runId],
    );
    const refresh = useCallback(async () => {
        const r = await call<{ sessions: NativeSession[] }>('list');
        setSessions(r.sessions);
    }, [call]);
    useEffect(() => {
        if (!open || !secure) {
            return;
        }

        const controller = new AbortController();
        void Promise.all([
            call<{ executionUid: number; noNewPrivileges: number }>('status'),
            call<{ sessions: NativeSession[] }>('list'),
        ])
            .then(([s, r]) => {
                if (!controller.signal.aborted) {
                    setStatus(s);
                    setSessions(r.sessions);
                    setError('');
                }
            })
            .catch((e) => {
                if (!controller.signal.aborted) {
                    setError(e.message);
                }
            });

        return () => controller.abort();
    }, [open, secure, call]);
    useEffect(() => {
        if (!open || !selected || !secure) {
            return;
        }

        let alive = true,
            inflight = false;
        cursor.current = 0;
        decoder.current = new TextDecoder();

        const read = async () => {
            if (inflight) {
                return;
            }

            inflight = true;

            try {
                const r = await call<Read>('read', { offset: cursor.current, sessionId: selected });

                if (!alive) {
                    return;
                }

                setSession(r.session);

                if (r.gap) {
                    decoder.current = new TextDecoder();
                    setError('Earlier RAM-only output was evicted; showing the remaining live buffer.');
                }

                const bytes = Uint8Array.from(atob(r.outputBase64), (c) => c.charCodeAt(0));
                const text = decoder.current.decode(bytes, { stream: true });
                cursor.current = r.offset;

                if (text) {
                    setLogs((v) => [...v.slice(-255), text]);
                }

                if (r.transcriptUnavailable) {
                    setError(
                        'Session metadata survived the service restart; the ephemeral transcript is unavailable. No commands were replayed.',
                    );
                }
            } catch (e) {
                if (alive) {
                    setError((e as Error).message);
                }
            } finally {
                inflight = false;
            }
        };

        void read();
        const timer = setInterval(() => void read(), 250);

        return () => {
            alive = false;
            clearInterval(timer);
        };
    }, [open, selected, secure, call]);
    const send = useCallback(
        (data: string) => {
            if (!selected || session?.status !== 'running') {
                return;
            }

            const points = Array.from(data);

            for (let i = 0; i < points.length; i += 1024) {
                queue.current.push({ data: points.slice(i, i + 1024).join(''), sid: selected });
            }

            if (sending.current) {
                return;
            }

            sending.current = true;

            void (async () => {
                try {
                    while (queue.current.length) {
                        const item = queue.current.shift()!;
                        await call('input', { data: item.data, nonce: crypto.randomUUID(), sessionId: item.sid });
                    }
                } catch {
                    queue.current = [];
                    setError('Input outcome is uncertain. It was not retried; reconnect output before typing again.');
                } finally {
                    sending.current = false;
                }
            })();
        },
        [selected, session?.status, call],
    );
    const resize = useCallback(
        (size: { cols: number; rows: number }) => {
            if (selected && session?.status === 'running') {
                void call('resize', { sessionId: selected, ...size }).catch((e) => setError(e.message));
            }
        },
        [call, selected, session?.status],
    );

    const create = async () => {
        try {
            const s = await call<NativeSession>('create', {
                cols: 100,
                consent,
                cwd,
                rows: 28,
                shell,
                timeoutSeconds: ttl,
            });
            setSession(s);
            setLogs([]);
            setSelected(s.id);
            setError('');
            await refresh();
        } catch (e) {
            setError((e as Error).message);
        }
    };

    const terminate = async () => {
        try {
            await call('cancel', { sessionId: selected });
            await refresh();
        } catch (e) {
            setError((e as Error).message);
        }
    };

    const saveMetadata = async () => {
        try {
            const r = await call<{ id: string }>('report', { consent: true, sessionId: selected });
            setReport(r.id);
        } catch (e) {
            setError((e as Error).message);
        }
    };

    return (
        <section
            aria-label="Native operator terminal"
            className="rounded-xl border border-red-500/20 bg-black/15 p-4"
            id="native-terminal"
        >
            <button
                className="text-sm font-semibold"
                onClick={() => {
                    setOpen(!open);

                    if (!open) {
                        setLogs([]);
                    }
                }}
                type="button"
            >
                {open ? 'Hide' : 'Open'} native host terminal
            </button>
            {open &&
                (!secure ? (
                    <p className="mt-3 text-sm">
                        Native terminals and sudo credentials require the protected application connection.{' '}
                        <a
                            className="text-red-300 underline"
                            href={`https://127.0.0.1:8547${window.location.pathname}#native-terminal`}
                        >
                            Open HTTPS terminal
                        </a>
                    </p>
                ) : (
                    <div className="mt-4 space-y-3">
                        <p className="text-xs text-slate-400">
                            Human operator only · OS UID {status?.executionUid ?? 'not checked'} · full host Bash/Zsh ·
                            sudo follows OS authentication. Heretic has no access. Transcripts and command input stay in
                            RAM; metadata may be saved explicitly.
                        </p>
                        <label className="block text-xs">
                            <input
                                checked={consent}
                                onChange={(e) => setConsent(e.target.checked)}
                                type="checkbox"
                            />{' '}
                            I authorize a full host shell under my mapped OS account
                        </label>
                        <div className="flex flex-wrap gap-2">
                            <select
                                aria-label="Native shell"
                                className="hex-select"
                                onChange={(e) => setShell(e.target.value)}
                                value={shell}
                            >
                                <option value="bash">Bash</option>
                                <option value="zsh">Zsh</option>
                            </select>
                            <input
                                aria-label="Native initial directory"
                                className="hex-input min-w-0 flex-1"
                                onChange={(e) => setCwd(e.target.value)}
                                value={cwd}
                            />
                            <select
                                aria-label="Native session lifetime"
                                className="hex-select"
                                onChange={(e) => setTTL(Number(e.target.value))}
                                value={ttl}
                            >
                                <option value={300}>5 minutes</option>
                                <option value={3600}>1 hour</option>
                                <option value={28800}>8 hours</option>
                            </select>
                            <button
                                className="hex-small-button"
                                disabled={!consent || !status || status.noNewPrivileges !== 0}
                                onClick={() => void create()}
                            >
                                New native tab
                            </button>
                            <button
                                className="hex-small-button"
                                onClick={() => void refresh().catch((e) => setError(e.message))}
                            >
                                Reconnect native sessions
                            </button>
                        </div>
                        <div
                            aria-label="Native host sessions"
                            className="flex flex-wrap gap-2"
                            role="tablist"
                        >
                            {sessions.map((s) => (
                                <button
                                    aria-selected={selected === s.id}
                                    className="hex-small-button"
                                    key={s.id}
                                    onClick={() => {
                                        setLogs([]);
                                        setSelected(s.id);
                                        setSession(s);
                                    }}
                                    role="tab"
                                >
                                    {s.id.slice(0, 8)} · {s.status}
                                </button>
                            ))}
                        </div>
                        {error && (
                            <p
                                className="text-xs text-red-300"
                                role="alert"
                            >
                                {error}
                            </p>
                        )}
                        {selected && (
                            <>
                                <p className="text-xs text-slate-400">
                                    Operator user UID {session?.executionUid} · PID {session?.process.pid} ·{' '}
                                    {session?.status} · exit {session?.exitCode ?? 'pending'}.{' '}
                                    {session?.inputHidden
                                        ? 'Protected input: canonical echo is disabled; input is never recorded.'
                                        : 'Click the terminal to type; arrows, Ctrl+C and other shortcuts go directly to the real PTY.'}
                                </p>
                                {session?.processes?.length ? (
                                    <p className="text-xs text-slate-500">
                                        Processes:{' '}
                                        {session.processes
                                            .map(
                                                (p) =>
                                                    `${p.name} PID ${p.pid} UID ${p.effectiveUid}${p.effectiveUid === 0 ? ' (operator sudo child observed)' : ''}`,
                                            )
                                            .join(' · ')}
                                    </p>
                                ) : null}
                                <Terminal
                                    appearance="kali"
                                    className="h-96"
                                    key={selected}
                                    logs={logs}
                                    onData={send}
                                    onResize={resize}
                                    rawStream
                                />
                                <div className="flex flex-wrap gap-2">
                                    <button
                                        className="hex-small-button"
                                        disabled={session?.status !== 'running'}
                                        onClick={() => send('\x03')}
                                    >
                                        Interrupt foreground command
                                    </button>
                                    <button
                                        className="hex-small-button"
                                        disabled={session?.status !== 'running'}
                                        onClick={() => void terminate()}
                                    >
                                        Terminate native session
                                    </button>
                                    <button
                                        className="hex-small-button"
                                        disabled={!session || session.status === 'running'}
                                        onClick={() => void saveMetadata()}
                                    >
                                        Save session metadata report
                                    </button>
                                </div>
                                {report && (
                                    <a
                                        className="text-xs text-red-300 underline"
                                        href={`/reports/${report}`}
                                    >
                                        Open native session metadata report
                                    </a>
                                )}
                            </>
                        )}
                    </div>
                ))}
        </section>
    );
}
