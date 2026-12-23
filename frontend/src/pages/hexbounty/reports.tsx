import { FileText, ShieldAlert } from 'lucide-react';
import { useEffect, useState } from 'react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';

import { exportReport, listCollection } from './hexbounty-api';
import { SafetyNotice, WorkspacePage } from './workspace-ui';

export default function HexBountyReports() {
    const [reports, setReports] = useState<Array<Record<string, unknown>>>([]);
    const [error, setError] = useState('');
    useEffect(() => {
        listCollection('reports')
            .then((data) => setReports((data.reports || []) as Array<Record<string, unknown>>))
            .catch((reason: unknown) => setError(reason instanceof Error ? reason.message : 'Reports unavailable'));
    }, []);

    return (
        <WorkspacePage
            description="Draft structured, evidence-backed findings without silently turning model output into a submission."
            eyebrow="Evidence to report"
            icon={<FileText className="size-6" />}
            title="Reports and findings"
        >
            <SafetyNotice>
                Only persisted backend reports are shown. Empty state means no finding has been asserted.
            </SafetyNotice>
            {error && <p className="text-destructive text-sm">{error}</p>}

            <section className="grid gap-4 sm:grid-cols-3">
                <Card className="border-red-500/15 bg-[linear-gradient(180deg,rgba(17,21,32,0.96),rgba(11,15,22,0.92))]">
                    <CardHeader className="pb-2">
                        <CardDescription>Persisted reports</CardDescription>
                        <CardTitle className="text-3xl text-white">{reports.length}</CardTitle>
                    </CardHeader>
                    <CardContent className="text-muted-foreground text-xs">
                        Saved records available for export.
                    </CardContent>
                </Card>
                <Card className="border-red-500/15 bg-[linear-gradient(180deg,rgba(17,21,32,0.96),rgba(11,15,22,0.92))]">
                    <CardHeader className="pb-2">
                        <CardDescription>Export formats</CardDescription>
                        <CardTitle className="text-3xl text-white">4</CardTitle>
                    </CardHeader>
                    <CardContent className="text-muted-foreground text-xs">
                        PDF, JSON, Markdown, and HTML are available when a report is persisted.
                    </CardContent>
                </Card>
                <Card className="border-red-500/15 bg-[linear-gradient(180deg,rgba(17,21,32,0.96),rgba(11,15,22,0.92))]">
                    <CardHeader className="pb-2">
                        <CardDescription>Review state</CardDescription>
                        <CardTitle className="text-xl text-white">Draft</CardTitle>
                    </CardHeader>
                    <CardContent className="text-muted-foreground text-xs">
                        Reports remain evidence-backed and reviewable before release.
                    </CardContent>
                </Card>
            </section>

            <Card className="border-red-500/15 bg-[linear-gradient(180deg,rgba(17,21,32,0.96),rgba(11,15,22,0.92))]">
                <CardHeader>
                    <CardTitle className="flex items-center gap-2 text-white">
                        <ShieldAlert className="size-4 text-red-300" /> Draft findings
                    </CardTitle>
                    <CardDescription>{reports.length} persisted report(s)</CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                    {reports.length ? (
                        reports.map((report, index) => {
                            const reportId = typeof report.id === 'string' ? report.id : '';

                            return (
                                <div
                                    className="rounded-2xl border border-red-500/10 bg-[#0b0f16] p-4"
                                    key={index}
                                >
                                    <div className="mb-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                                        <Badge
                                            className="w-fit border-amber-500/25 bg-amber-500/10 text-amber-200"
                                            variant="outline"
                                        >
                                            Draft
                                        </Badge>
                                        {reportId && (
                                            <div className="flex flex-wrap gap-2">
                                                {(['pdf', 'json', 'markdown', 'html'] as const).map((format) => (
                                                    <Button
                                                        asChild
                                                        key={format}
                                                        size="sm"
                                                        variant="outline"
                                                    >
                                                        <a
                                                            className="no-underline"
                                                            href={exportReport(reportId, format)}
                                                            rel="noopener noreferrer"
                                                            target="_blank"
                                                        >
                                                            {format}
                                                        </a>
                                                    </Button>
                                                ))}
                                            </div>
                                        )}
                                    </div>
                                    <pre className="overflow-x-auto rounded-xl border border-red-500/10 bg-black/10 p-3 text-xs whitespace-pre-wrap text-slate-200">
                                        {JSON.stringify(report, null, 2)}
                                    </pre>
                                </div>
                            );
                        })
                    ) : (
                        <div className="rounded-xl border border-slate-500/20 bg-slate-500/5 p-4 text-sm text-slate-300">
                            No reports have been persisted.
                        </div>
                    )}
                </CardContent>
            </Card>
        </WorkspacePage>
    );
}
