import { describe, expect, it } from 'vitest';

import { type AssessmentScope, buildAssessmentBrief } from './assessment-brief';

const scope: AssessmentScope = {
    allowed: 'app.example.test:443; 1 request/second',
    authorized: true,
    enabled: true,
    excluded: '/admin and third parties',
    target: 'https://app.example.test',
};

describe('assessment planning brief', () => {
    it('does not change ordinary flows', () => {
        expect(buildAssessmentBrief({ ...scope, enabled: false, target: '' })).toBe('');
    });

    it.each(['', 'file:///etc/passwd', 'javascript:alert(1)', 'https://user:secret@example.test'])(
        'rejects unsupported or credential-bearing target %s',
        (target) => {
            expect(() => buildAssessmentBrief({ ...scope, target })).toThrow();
        },
    );

    it('requires explicit authorization and allowed assets', () => {
        expect(() => buildAssessmentBrief({ ...scope, authorized: false })).toThrow(/Confirm authorization/);
        expect(() => buildAssessmentBrief({ ...scope, allowed: ' ' })).toThrow(/allowed assets/);
    });

    it('preserves scope, demands evidence and requests approval before execution and installs', () => {
        const brief = buildAssessmentBrief(scope);
        expect(brief).toContain(scope.allowed);
        expect(brief).toContain(scope.excluded);
        expect(brief).toContain('Start with planning only');
        expect(brief).toContain('request explicit approval before execution');
        expect(brief).toContain('ask approval before any install');
        expect(brief).toContain('never expose secrets or hidden model reasoning');
        expect(brief).toContain('Never promise a bug');
        expect(brief).toContain('if disabled');
        expect(brief).not.toContain('Run exactly:');
    });
});
