// Dogfood 2, P-06: the alert mark stood up to half a bucket beside the stage
// mark of the same event.
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { CampaignEvents } from '../../lib/api';
import { clusterPoints, markSpan, timelineLanes } from '../../lib/campaignViz';
import { ACTOR, CAMPAIGN, EVENTS, MEMBER, PARTIES } from '../../test/campaign';
import { CampaignTimeline } from './CampaignTimeline';

const num = (e: Element | null | undefined, name: string) => Number(e?.getAttribute(name));

describe('the place of one alert (P-06)', () => {
  const at = '2026-10-24T01:07:30Z';
  const lane = (alerts: number, members = [{ ...MEMBER, eventAt: at }]) =>
    timelineLanes({ bucketSeconds: 600, lanes: [{ machineKey: ACTOR.machineKey, buckets: [{ at: '2026-10-24T01:00:00Z', alerts }] }] }, members, PARTIES)[0];
  const x = (l: ReturnType<typeof lane>) => clusterPoints(l.points, (t) => t, 18)[0];

  it('is the event time of its investigation, and the span keeps the bucket', () => {
    const c = x(lane(1));
    expect(c.x0).toBe(Date.parse(at));
    expect(markSpan(c, 600_000)).toEqual({ from: Date.parse('2026-10-24T01:00:00Z'), to: Date.parse('2026-10-24T01:10:00Z') });
  });

  it.each([
    ['two alerts', lane(2)],
    ['two investigations', lane(1, [{ ...MEMBER, eventAt: at }, { ...MEMBER, runId: 'run-2', eventAt: at }])],
    ['a finding alone', lane(1, [{ ...MEMBER, kind: 'finding', eventAt: at }])],
    ['an investigation of another bucket', lane(1, [{ ...MEMBER, eventAt: '2026-10-24T02:00:00Z' }])],
  ])('NEGATIVE CONTROL: stays at the middle of the bucket with %s', (_name, l) => {
    expect(x(l).x0).toBe(Date.parse('2026-10-24T01:05:00Z'));
  });

  it('sits on the stage mark of the chart', () => {
    const events: CampaignEvents = { ...EVENTS, timeline: { bucketSeconds: 600, lanes: [{ machineKey: ACTOR.machineKey, buckets: [{ at: '2026-10-24T01:00:00Z', alerts: 1 }] }] } };
    render(
      <CampaignTimeline
        events={events}
        members={[{ ...MEMBER, eventAt: at }]}
        parties={PARTIES}
        ladder={[{ ...CAMPAIGN.ladder[0], reached: true, firstAt: at, heldBy: null }]}
        selection={null}
        onSelect={() => {}}
      />,
    );
    const mark = screen.getByTestId('timeline-mark').querySelector('rect');
    const line = screen.getByTestId('timeline-flag').querySelector('line');
    expect(num(mark, 'x') + num(mark, 'width') / 2).toBeCloseTo(num(line, 'x1'), 3);
  });
});
