import { Button } from '@/components/ui/button';

export type AssessmentAnalysis = {
    dns: Array<Record<string, unknown>>;
    failedOperationIds: string[];
    findings: Array<{
        confidence: string;
        disposition: string;
        evidenceIds: string[];
        id: string;
        observation: Record<string, unknown>;
        operationIds: string[];
        severity: string;
        vulnerabilityConfirmed: boolean;
    }>;
    recommendations: Array<{ evidenceIds: string[]; findingId: string; text: string }>;
    replanningSuggested: boolean;
    services: Array<Record<string, unknown>>;
    technologies: Array<Record<string, unknown>>;
    tls: Array<Record<string, unknown>>;
};

type Props = {
    analysis?: AssessmentAnalysis;
    confidence: string;
    onReview: (findingId: string, disposition: string) => void;
    pending: boolean;
    rationale: string;
    severity: string;
};

export default function LabAnalysis({ analysis, confidence, onReview, pending, rationale, severity }: Props) {
    if (!analysis) {
        return <p>Structured analysis is unavailable until the authenticated host returns evidence.</p>;
    }

    return (
        <section
            aria-label="Evidence-correlated findings"
            className="space-y-3 rounded-lg border p-3"
        >
            <h3 className="font-semibold">Service inventory and findings review</h3>
            <p className="text-xs">
                {analysis.services.length} service observations · {analysis.technologies.length} technology observations
                · {analysis.dns.length} DNS/passive observations · {analysis.tls.length} TLS observations
            </p>
            <p className="text-xs">
                Observations and fingerprint hypotheses are evidence-linked. No vulnerability is automatically
                confirmed.
            </p>
            {!analysis.findings.length && <p>No intact evidence-backed findings are available.</p>}
            {analysis.findings.map((finding) => (
                <article
                    className="space-y-2 rounded border p-3 text-xs"
                    key={finding.id}
                >
                    <h4>
                        {String(finding.observation.kind ?? 'Observation')} · {finding.disposition}
                    </h4>
                    <p>{finding.id}</p>
                    <p>
                        Severity {finding.severity} · Confidence {finding.confidence}
                    </p>
                    <pre className="max-h-40 overflow-auto whitespace-pre-wrap">
                        {JSON.stringify(finding.observation, null, 2)}
                    </pre>
                    <p>Evidence: {finding.evidenceIds.join(', ')}</p>
                    <div className="flex flex-wrap gap-2">
                        {[
                            { label: 'Confirm observation', value: 'confirmed_observation' },
                            { label: 'Mark false positive', value: 'false_positive' },
                            { label: 'Needs review', value: 'needs_review' },
                        ].map((choice) => (
                            <Button
                                disabled={pending || rationale.trim().length < 8}
                                key={choice.value}
                                onClick={() => onReview(finding.id, choice.value)}
                                variant="outline"
                            >
                                {choice.label}
                            </Button>
                        ))}
                    </div>
                    <p>
                        Review uses the rationale above, severity {severity}, confidence {confidence}; this does not
                        assert exploitability.
                    </p>
                </article>
            ))}
            <h4>Evidence-backed recommendations</h4>
            {analysis.recommendations.map((item, index) => (
                <p
                    className="text-xs"
                    key={`${item.findingId}-${index}`}
                >
                    {item.text} · {item.evidenceIds.join(', ')}
                </p>
            ))}
        </section>
    );
}
