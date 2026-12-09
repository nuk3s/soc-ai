// The day ticks of the queue timeline (browser walk 2026-11-23, Q15). At
// 1024 px the last tick read "11-" with "23" on the line below, next to
// "now". Each tick label is one line now. A day start in the last 12 hours
// has its tick line and no label: the label "now" holds that place.
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { NeedsYouItem } from '../../lib/api';
import { QueueTimeline } from './QueueTimeline';

function lead(eventAt: string): NeedsYouItem {
  return {
    type: 'lead',
    id: '9',
    title: 'Lead 9 on 192.0.2.10',
    detail: 'Observations: alert.',
    since: eventAt,
    href: '/leads/9',
    stage: null,
    eventAt,
    part: 'threat',
    ageGroup: 'week',
  };
}

function ticksAt(now: string) {
  const at = Date.parse(now);
  render(<QueueTimeline items={[lead(new Date(at - 2 * 3600_000).toISOString())]} now={at} />);
  return screen.getAllByTestId('queue-timeline-tick');
}

describe('the day ticks of the queue timeline', () => {
  it('keeps each label on one line', () => {
    const labels = ticksAt('2026-11-23T20:00:00Z');
    expect(labels.length).toBeGreaterThan(0);
    for (const label of labels) expect(label.className).toContain('whitespace-nowrap');
  });

  it('gives no label to a day start in the last 12 hours, next to "now"', () => {
    // 07:13 UTC: the start of 11-23 is 7 hours before now.
    const labels = ticksAt('2026-11-23T07:13:00Z');
    expect(labels.map((l) => l.textContent)).toEqual(['11-17', '11-18', '11-19', '11-20', '11-21', '11-22']);
    expect(screen.getByText('now')).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: a day start 20 hours before now keeps its label', () => {
    const labels = ticksAt('2026-11-23T20:00:00Z');
    expect(labels.map((l) => l.textContent)).toEqual(['11-17', '11-18', '11-19', '11-20', '11-21', '11-22', '11-23']);
  });
});
