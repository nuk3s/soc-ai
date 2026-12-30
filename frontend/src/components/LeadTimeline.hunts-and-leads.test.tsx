// The times of the lead timeline after the second visual dogfood (lane
// hunts-and-leads). Every address is a documentation address.
import { render } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { ShellProvider } from '../shell/ShellContext';
import { LeadTimeline } from './LeadTimeline';

const lead = (observations: unknown[]) => ({
  id: 6,
  status: 'hunting',
  entities: [['host', '192.0.2.10']],
  kinds: ['alert'],
  observations,
});

describe('HHC2-08, P-18: the times of the lead timeline', () => {
  const row = (id: number, over: Record<string, unknown>) => ({
    id,
    kind: 'above_baseline',
    spec_id: 'profile-connection-rate',
    summary: `The rate ${id}.`,
    occurrences: 1,
    first_seen_at: null,
    observed_at: null,
    source: 'profile',
    shadow: false,
    weight_now: 0.5,
    birth_weight: 0.7,
    analytic_exists: true,
    born_at: '2026-12-20T07:53:00Z',
    ...over,
  });
  const window = (first_seen: string, last_seen: string) => ({ evidence: { first_seen, last_seen }, observed_at: '2026-12-20T07:53:00Z' });
  const data = {
    ...lead([
      row(1, window('2026-12-20T07:00:00Z', '2026-12-20T07:55:00Z')),
      row(2, { observed_at: '2026-12-20T04:50:00Z' }),
      row(3, window('2026-12-20T02:00:00Z', '2026-12-20T03:00:00Z')),
      row(4, { born_at: '2026-12-20T02:30:00Z' }),
    ]),
    formed_at: '2026-12-19T10:00:00Z',
    updated_at: null,
    hunts: [],
    decisions: [],
  };
  it('prints the time that the rows sort on, newest first', () => {
    render(
      <MemoryRouter>
        <ShellProvider>
          <LeadTimeline lead={data as never} />
        </ShellProvider>
      </MemoryRouter>,
    );
    const shown = [...document.querySelectorAll<HTMLElement>('[data-testid^="observation-time-"]')];
    expect(shown.map((t) => t.textContent?.slice(11, 16))).toEqual(['07:55', '04:50', '03:00', '02:30']);
    expect(shown[0].title).toMatch(/^Newest event .+\. Recorded 2026-12-20 07:53 UTC\.$/);
    expect(shown[1].title).toMatch(/^Event time .+\. Recorded 2026-12-20 07:53 UTC\.$/);
    expect(shown[3].title).toMatch(/^Recorded .+No document time is on record\.$/);
  });
});
