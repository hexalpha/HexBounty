import { useEffect, useState } from 'react';

import { request } from './hexbounty-api';
import { WorkspaceStat } from './workspace-ui';

type Health = {
    authenticatedTLSMCP: boolean;
    database: string;
    hostAgent: boolean;
    modelHealth: string;
    queue: { completed: number; needsReview: number; queued: number; running: number };
    resources?: { hostAgentRssKiB?: number; hostAgentThreads?: number; loadAverage1m?: number };
};

export default function AssessmentHealth() {
    const [health, setHealth] = useState<Health>();
    const [failed, setFailed] = useState(false);
    useEffect(() => {
        const controller = new AbortController();
        const refresh = () =>
            void request<Health>('/assessment-status', { signal: controller.signal })
                .then((value) => {
                    if (!controller.signal.aborted) {
                        setHealth(value);
                        setFailed(false);
                    }
                })
                .catch(() => {
                    if (!controller.signal.aborted) {
                        setFailed(true);
                    }
                });
        refresh();
        const timer = window.setInterval(refresh, 10000);

        return () => {
            controller.abort();
            window.clearInterval(timer);
        };
    }, []);

    if (failed) {
        return <p role="status">Assessment health unavailable; no status is inferred.</p>;
    }

    return (
        <section
            aria-label="Assessment system health"
            className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4"
        >
            <WorkspaceStat
                detail="Authenticated application persistence"
                label="PostgreSQL"
                value={health?.database ?? 'Checking'}
            />
            <WorkspaceStat
                detail="Verified TLS and token-authenticated host RPC"
                label="TLS MCP / Kali"
                value={
                    health ? (health.authenticatedTLSMCP && health.hostAgent ? 'Connected' : 'Unavailable') : 'Checking'
                }
            />
            <WorkspaceStat
                detail={
                    health
                        ? `${health.queue.running} running · ${health.queue.needsReview} need review`
                        : 'Loading persisted execution ledger'
                }
                label="Scoped Kali queue"
                value={health ? health.queue.queued + health.queue.running : '—'}
            />
            <WorkspaceStat
                detail={health?.modelHealth ?? 'Model health checked during planning'}
                label="Completed Kali jobs"
                value={health?.queue.completed ?? '—'}
            />
            {health?.resources?.hostAgentRssKiB !== undefined && (
                <WorkspaceStat
                    detail={`${health.resources.hostAgentThreads ?? '—'} threads · host load ${health.resources.loadAverage1m ?? '—'}`}
                    label="Host agent memory"
                    value={`${(health.resources.hostAgentRssKiB / 1024).toFixed(1)} MiB`}
                />
            )}
        </section>
    );
}
