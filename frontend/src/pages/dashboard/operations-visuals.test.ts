import { describe, expect, it } from 'vitest';

import type { FlowFragmentFragment } from '@/graphql/types';

import { activitySeries } from './operations-visuals';

describe('activitySeries', () => {
    it('counts updates in the correct local day and ignores invalid or older dates', () => {
        const now = new Date(2026, 11, 23, 12);
        const flows = [
            new Date(2026, 11, 23, 1).toISOString(),
            new Date(2026, 11, 22, 23).toISOString(),
            new Date(2026, 11, 15, 12).toISOString(),
            'invalid',
        ].map((updatedAt) => ({ updatedAt }) as FlowFragmentFragment);
        const series = activitySeries(flows, now);
        expect(series).toHaveLength(7);
        expect(series.map((day) => day.count)).toEqual([0, 0, 0, 0, 0, 1, 1]);
    });
});
