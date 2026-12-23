import { Archive, FolderOpen } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';

import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';

import { request } from './hexbounty-api';
import { WorkspacePage } from './workspace-ui';

export default function HexBountyArtifacts() {
    const [artifacts, setArtifacts] = useState<
        Array<{
            checksum?: string;
            evidenceId?: string;
            evidenceUrl: string;
            executionId: string;
            runId: string;
            status: string;
            url: string;
        }>
    >([]);
    const [hasMore, setHasMore] = useState(false);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState('');
    useEffect(() => {
        request<{ artifacts: typeof artifacts; hasMore: boolean }>('/artifacts')
            .then((data) => {
                setArtifacts(data.artifacts || []);
                setHasMore(data.hasMore);
            })
            .catch((reason: unknown) => setError(reason instanceof Error ? reason.message : 'Artifacts unavailable'));
    }, []);

    return (
        <WorkspacePage
            description="Keep screenshots, terminal output, notes, and generated reports attached to their originating run."
            eyebrow="Evidence store"
            icon={<Archive className="size-6" />}
            title="Artifacts"
        >
            {error && <p className="text-destructive text-sm">{error}</p>}
            <Card>
                <CardHeader>
                    <CardTitle className="flex items-center gap-2">
                        <FolderOpen className="size-4" /> Persisted evidence
                    </CardTitle>
                    <CardDescription>{artifacts.length} backend artifact(s)</CardDescription>
                </CardHeader>
                <CardContent>
                    {artifacts.length ? (
                        artifacts.map((artifact, index) => (
                            <article
                                className="mb-3 space-y-2 rounded-xl border p-4 text-xs"
                                key={artifact.executionId || index}
                            >
                                <p>
                                    {artifact.status} · Execution {artifact.executionId}
                                </p>
                                <p className="break-all">
                                    Evidence: {artifact.evidenceId || 'No retained evidence'} · Checksum:{' '}
                                    {artifact.checksum || 'Unavailable'}
                                </p>
                                <Link
                                    className="mr-4 text-red-300 underline"
                                    to={artifact.url}
                                >
                                    Open assessment
                                </Link>
                                <a
                                    className="text-red-300 underline"
                                    href={artifact.evidenceUrl}
                                    rel="noreferrer"
                                    target="_blank"
                                >
                                    View authenticated evidence JSON
                                </a>
                            </article>
                        ))
                    ) : (
                        <p className="text-muted-foreground text-sm">No artifacts have been persisted.</p>
                    )}
                    {hasMore && (
                        <Button
                            disabled={loading}
                            onClick={() => {
                                setLoading(true);
                                void request<{ artifacts: typeof artifacts; hasMore: boolean }>(
                                    `/artifacts?offset=${artifacts.length}`,
                                )
                                    .then((data) => {
                                        setArtifacts((current) => [...current, ...data.artifacts]);
                                        setHasMore(data.hasMore);
                                    })
                                    .catch(() => setError('Evidence page unavailable'))
                                    .finally(() => setLoading(false));
                            }}
                        >
                            Load more evidence
                        </Button>
                    )}
                </CardContent>
            </Card>
        </WorkspacePage>
    );
}
