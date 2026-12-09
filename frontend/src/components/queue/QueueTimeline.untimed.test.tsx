// Walk 3 2026-12-06, decide-x3: the column "Older" of the timeline counted
// 7 leads with no event time as old items ("Older · 13"). The column now
// counts an item with no event time apart.
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import type { NeedsYouItem } from '../../lib/api';
import { QueueTimeline, restLaneWords } from './QueueTimeline';

const NOW = Date.parse('2026-12-06T22:00:00Z');

function lead(id: string, eventAt: string | null): NeedsYouItem {
  return {
    type: 'lead',
    id,
    title: `Lead ${id} on 192.0.2.10`,
    detail: 'Observations: alert.',
    since: '2026-12-06T20:00:00Z',
    href: `/leads/${id}`,
    stage: null,
    eventAt,
    part: 'threat',
    ageGroup: 'older',
  };
}

afterEach(cleanup);

describe('the items with no event time on the queue timeline', () => {
  it('counts the items with no event time apart from the older items', () => {
    render(
      <QueueTimeline
        items={[lead('1', '2026-09-01T10:00:00Z'), lead('2', null), lead('3', null)]}
        now={NOW}
      />,
    );
    expect(screen.getByTestId('queue-timeline-older').firstElementChild).toHaveTextContent(/^Older · 1$/);
    expect(screen.getByTestId('queue-timeline-untimed')).toHaveTextContent('No time · 2');
    expect(screen.getByTestId('queue-timeline-untimed')).toHaveAttribute('title', '2 items have no event time.');
  });

  it('NEGATIVE CONTROL: with an event time on each item, no count of untimed items shows', () => {
    render(<QueueTimeline items={[lead('1', '2026-09-01T10:00:00Z'), lead('2', '2026-08-01T10:00:00Z')]} now={NOW} />);
    expect(screen.getByTestId('queue-timeline-older').firstElementChild).toHaveTextContent(/^Older · 2$/);
    expect(screen.queryByTestId('queue-timeline-untimed')).toBeNull();
  });
});

// Walk 4 2026-12-07, decide-y6: the hover of "+4" said "Lead: 4 more older
// items." for leads with no event time.
describe('the words of the rest of a lane', () => {
  it('names the items with no event time', () => {
    expect(restLaneWords('Lead', 4, true)).toBe('Lead: 4 more items with no event time.');
    expect(restLaneWords('Lead', 1, true)).toBe('Lead: 1 more item with no event time.');
  });
  it('NEGATIVE CONTROL: a rest with an event time keeps the older words', () => {
    expect(restLaneWords('True positive', 3, false)).toBe('True positive: 3 more older items.');
  });
});
