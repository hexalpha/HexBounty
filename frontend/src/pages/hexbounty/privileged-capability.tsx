import { useCallback, useEffect, useState } from 'react';

import { request } from './hexbounty-api';
type Operation = {
    expiresAt: number;
    fingerprint: string;
    id: string;
    result?: {
        capNetRaw: boolean;
        evidenceChecksum: string;
        executionUid: number;
        packetsReceived: number;
        packetsSent: number;
    };
    status: string;
};

export default function PrivilegedCapability({
    mode,
    onRefresh,
    permitted,
    runId,
}: {
    mode?: string;
    onRefresh: () => Promise<void>;
    permitted: boolean;
    runId: string;
}) {
    const [busy, setBusy] = useState(false),
        [error, setError] = useState(''),
        [info, setInfo] = useState<{
            available: boolean;
            installed: boolean;
            process?: { effectiveCapabilities: string; executionUid: number };
        }>(),
        [op, setOp] = useState<Operation>();
    const secure = window.location.protocol === 'https:';
    const [now, setNow] = useState(Date.now);
    const call = useCallback(
        <T,>(operation: string, parameters: Record<string, unknown> = {}) =>
            request<T>(`/runs/${runId}/operator-terminal`, {
                body: JSON.stringify({ action: 'privileged', operation, parameters }),
                method: 'POST',
            }),
        [runId],
    );
    useEffect(() => {
        if (!secure) {
            return;
        }

        let alive = true;
        void call<typeof info>('status')
            .then((v) => {
                if (alive) {
                    setInfo(v);
                }
            })
            .catch((e) => {
                if (alive) {
                    setError(e.message);
                }
            });
        const saved = sessionStorage.getItem('hex-privileged:' + runId);

        if (saved) {
            void call<Operation>('result', { operationId: saved })
                .then((v) => {
                    if (alive) {
                        setOp(v);
                    }
                })
                .catch(() => undefined);
        }

        return () => {
            alive = false;
        };
    }, [call, runId, secure]);
    useEffect(() => {
        if (!secure || !op?.id) {
            return;
        }

        let alive = true;
        const timer = setInterval(
            () =>
                void call<Operation>('result', { operationId: op.id })
                    .then((v) => {
                        if (alive) {
                            setOp(v);
                            setNow(Date.now());
                        }
                    })
                    .catch(() => undefined),
            2000,
        );

        return () => {
            alive = false;
            clearInterval(timer);
        };
    }, [call, op?.id, secure]);

    const control = async (action: string) => {
        setBusy(true);
        setError('');

        try {
            let r: Operation;

            if (action === 'propose') {
                r = await call<Operation>('propose');
            } else {
                r = await call<Operation>(action, {
                    operationId: op?.id,
                    ...(action === 'approve'
                        ? { confirmation: 'approve-loopback-icmp-v1', fingerprint: op?.fingerprint }
                        : {}),
                });
            }

            if (r.id) {
                setOp(r);
                sessionStorage.setItem('hex-privileged:' + runId, r.id);
            } else if (op) {
                setOp(await call<Operation>('result', { operationId: op.id }));
            }

            await onRefresh();
        } catch (e) {
            setError((e as Error).message);
        } finally {
            setBusy(false);
        }
    };

    const plan = async () => {
        setBusy(true);
        setError('');

        try {
            const thread = await request<{ session?: { status?: string } }>(`/runs/${runId}/work/thread`).catch(
                () => undefined,
            );

            if (thread?.session?.status) {
                await request(`/runs/${runId}/work/agent`, {
                    body: JSON.stringify({ action: 'resume', nonce: crypto.randomUUID() }),
                    method: 'POST',
                });
                await onRefresh();

                return;
            }

            await request(`/runs/${runId}/lab/plan`, {
                body: JSON.stringify({
                    dependencyMode: 'sequential',
                    maxTasks: 1,
                    mode: mode === 'AUTONOMOUS' ? 'automatic' : 'semi-automatic',
                    objective:
                        'Use lab_privileged once to run the separately approved single-packet loopback diagnostic, retain its actual UID/capability receipt, then create a report. Do not request another capability or target.',
                }),
                method: 'POST',
            });
            await onRefresh();
        } catch (e) {
            setError((e as Error).message);
        } finally {
            setBusy(false);
        }
    };

    return (
        <section
            aria-label="Approved privileged capability"
            className="rounded-xl border border-red-500/20 bg-black/15 p-4"
        >
            <h3 className="text-sm font-semibold">Approved privileged capability</h3>
            <p className="mt-2 text-xs text-slate-400">
                One ICMP echo to 127.0.0.1 on lo · CAP_NET_RAW only · two-second limit · single-use approval expires 60
                seconds after proposal. No root shell or arbitrary privileged command.
            </p>
            {!secure ? (
                <p className="mt-3 text-xs">
                    Open this Work session over HTTPS to inspect or approve privileged operations.
                </p>
            ) : (
                <>
                    <p className="mt-2 text-xs">
                        Broker:{' '}
                        {info?.installed
                            ? info.available
                                ? `connected · non-root UID ${info.process?.executionUid}`
                                : 'installed, unavailable'
                            : 'not installed / not checked'}
                    </p>
                    {!permitted && (
                        <p className="mt-2 text-xs text-slate-400">
                            This scope did not authorize the privileged method. Create an owned loopback Work task with
                            its separate capability option to use it.
                        </p>
                    )}
                    {error && (
                        <p
                            className="mt-2 text-xs text-red-300"
                            role="alert"
                        >
                            {error}
                        </p>
                    )}
                    <div className="mt-3 flex flex-wrap gap-2">
                        <button
                            className="hex-small-button"
                            disabled={busy || !permitted || !info?.available}
                            onClick={() => void control('propose')}
                        >
                            Review loopback capability
                        </button>
                        {op?.status === 'proposed' && (
                            <button
                                className="hex-small-button"
                                disabled={busy || now / 1000 > op.expiresAt}
                                onClick={() => void control('approve')}
                            >
                                Approve this one privileged operation
                            </button>
                        )}
                        {op?.status === 'approved' && (
                            <button
                                className="hex-small-button"
                                disabled={busy || now / 1000 > op.expiresAt}
                                onClick={() => void plan()}
                            >
                                Ask Heretic to plan approved diagnostic
                            </button>
                        )}
                        {op && ['approved', 'proposed', 'running'].includes(op.status) && (
                            <button
                                className="hex-small-button"
                                disabled={busy}
                                onClick={() => void control('cancel')}
                            >
                                Revoke privileged approval
                            </button>
                        )}
                        {op && (
                            <button
                                className="hex-small-button"
                                disabled={busy}
                                onClick={() => void control('result')}
                            >
                                Refresh capability receipt
                            </button>
                        )}
                    </div>
                    {op && (
                        <div className="mt-3 space-y-1 text-xs break-all text-slate-400">
                            <p>
                                Operation {op.id} · {op.status}
                            </p>
                            <p>Exact fingerprint: {op.fingerprint}</p>
                            <p>Lease expires: {new Date(op.expiresAt * 1000).toLocaleTimeString()}</p>
                            {op.result && (
                                <p>
                                    Actual broker UID {op.result.executionUid} · CAP_NET_RAW{' '}
                                    {String(op.result.capNetRaw)} · sent {op.result.packetsSent} / received{' '}
                                    {op.result.packetsReceived} · SHA-256 {op.result.evidenceChecksum}
                                </p>
                            )}
                        </div>
                    )}
                </>
            )}
        </section>
    );
}
