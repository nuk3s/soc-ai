// Dogfood 2, the lane campaign-page: each entry of the key of the timeline is
// a mark that the chart shows
// (CI2-06, CI-13, WK-10).
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { CampaignAuthorizationRecord, CampaignChange, CampaignEvents, CampaignHuntAnswer } from '../../lib/api';
import { offAxisWords } from '../../lib/campaignWords';
import { ACTOR, AUTHORIZATION, CAMPAIGN, EVENTS } from '../../test/campaign';
import { CampaignTimeline } from './CampaignTimeline';

const WARN = 'rgb(var(--warn))';
const GREY = 'rgb(var(--text-2))';
const DECIDED: CampaignChange = { id: 60, type: 'decided', at: '2026-11-14T10:00:00Z', detail: { decision: 'authorized', by: 'admin' } };
const REVOKED: CampaignChange = { id: 61, type: 'reopened', at: '2026-11-14T12:00:00Z', detail: { cause: 'revoked', by: 'admin' } };
const HUNT = { huntId: 'hunt-1', outcome: 'new_activity', huntAt: '2026-11-14T11:00:00Z', findings: [] } as unknown as CampaignHuntAnswer;

function mount(over: Partial<Parameters<typeof CampaignTimeline>[0]> = {}) {
  return render(
    <CampaignTimeline
      events={EVENTS}
      members={CAMPAIGN.members}
      parties={CAMPAIGN.parties}
      ladder={CAMPAIGN.ladder}
      changes={[DECIDED, REVOKED]}
      answer={HUNT}
      selection={null}
      onSelect={() => {}}
      {...over}
    />,
  );
}

const marks = () => screen.queryAllByTestId('timeline-decision');
const squares = () => screen.queryAllByTestId('timeline-key-square');
const fill = (e: Element | null | undefined) => e?.querySelector('rect')?.getAttribute('fill') ?? null;
const num = (e: Element | null | undefined, name: string) => Number(e?.getAttribute(name));

describe('the key of the decisions (CI2-06, CI-13)', () => {
  it('has one sample for each color of the chart, with the names of its marks', () => {
    mount();
    expect(squares().map((s) => s.textContent)).toEqual(['Decision', 'Hunt', 'Opened again']);
    expect(squares().map(fill)).toEqual([GREY, 'rgb(var(--danger))', WARN]);
    // A key entry and no mark, or a mark and no key entry, is a fault.
    expect(new Set(squares().map(fill))).toEqual(new Set(marks().map(fill)));
  });

  it('joins two names that share one color', () => {
    mount({ answer: { ...HUNT, outcome: 'no_new_event' } as CampaignHuntAnswer });
    expect(squares().map((s) => s.textContent)).toEqual(['Decision or hunt', 'Opened again']);
  });

  it('sets the marks at the right edge side by side, the newest at the edge', () => {
    mount();
    const x = marks().map((m) => num(m, 'data-x'));
    // The oldest first: the decision, the hunt and the revoke.
    expect(marks().map((m) => m.getAttribute('data-type'))).toEqual(['decided', 'hunt_answer', 'reopened']);
    // A square is 8 px wide, so 10 px between two centers shows each one.
    expect(x[1] - x[0]).toBeGreaterThanOrEqual(10);
    expect(x[2] - x[1]).toBeGreaterThanOrEqual(10);
    // The name starts left of the first mark.
    const label = screen.getByTestId('timeline-decision-label');
    expect(label.textContent).toBe('2 decisions and 1 hunt after the activity.');
    expect(num(label, 'x')).toBeLessThanOrEqual(x[0] - 8);
    expect(label.getAttribute('text-anchor')).toBe('end');
  });

  it('sets the marks at the left edge side by side too', () => {
    const early = (c: CampaignChange, at: string) => ({ ...c, at });
    mount({ answer: null, changes: [early(DECIDED, '2026-10-01T10:00:00Z'), early(REVOKED, '2026-10-02T10:00:00Z')] });
    const x = marks().map((m) => num(m, 'data-x'));
    expect(x[1] - x[0]).toBeGreaterThanOrEqual(10);
    expect(num(screen.getByTestId('timeline-decision-label'), 'x')).toBeGreaterThan(x[1]);
  });

  it('NEGATIVE CONTROL: marks of one color share one place, and one mark stays at the edge', () => {
    mount({ answer: null, changes: [DECIDED, { ...DECIDED, id: 62, at: '2026-11-15T10:00:00Z' }] });
    const x = marks().map((m) => num(m, 'data-x'));
    expect(x[0]).toBe(x[1]);
  });
});

describe('the words of the edge', () => {
  it('states one count when the names do not fit beside the column of the machines', () => {
    const box = vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 0, 390, 200));
    const day = (n: number) => `2026-11-${10 + n}T10:00:00Z`;
    const comments = Array.from({ length: 11 }, (_, i): CampaignChange => ({ id: 80 + i, type: 'case_comment', at: day(i), detail: { caseId: 'case-1', for: 'stage' } }));
    const closes = Array.from({ length: 12 }, (_, i): CampaignChange => ({ ...DECIDED, id: 100 + i, at: day(i) }));
    mount({ changes: [...comments, ...closes], authorization: { ...AUTHORIZATION, state: 'expired', expiresAt: '2026-11-26T10:00:00Z' } });
    const label = screen.getByTestId('timeline-decision-label');
    expect(label.textContent).toBe('25 marks after the activity.');
    box.mockRestore();
  });


  it('names the hunt, the comments and the expiry', () => {
    expect(offAxisWords(2, 'after', { hunts: 1 })).toBe('2 decisions and 1 hunt after the activity.');
    expect(offAxisWords(1, 'after', { comments: 2, expiries: 1 })).toBe('1 decision, 2 comments and 1 expiry after the activity.');
    expect(offAxisWords(0, 'before', { hunts: 1, comments: 1 })).toBe('1 comment and 1 hunt before the activity.');
  });
});

describe('the two bands (CI2-06)', () => {
  const REVOKED_RECORD: Pick<CampaignAuthorizationRecord, 'label' | 'at' | 'startsAt' | 'expiresAt' | 'state'> = { ...AUTHORIZATION, state: 'revoked' };

  it('draws the period at the top edge and the later time at the bottom edge, also in the key', () => {
    mount({ authorization: REVOKED_RECORD, since: { boundary: '2026-10-24T01:00:00Z', words: 'After the boundary.' } });
    for (const [band, bar] of [['timeline-period', 'top'], ['timeline-since', 'bottom']] as const) {
      for (const id of [band, band.replace('timeline-', 'timeline-key-')]) {
        const [tint, line] = [...screen.getByTestId(id).querySelectorAll('rect')];
        const [y0, y1] = [num(tint, 'y'), num(tint, 'y') + num(tint, 'height')];
        if (bar === 'top') expect(num(line, 'y')).toBe(y0);
        else expect(num(line, 'y') + num(line, 'height')).toBe(y1);
      }
    }
  });
});

describe('the samples of the alerts and of the stages (CI-13, WK-10)', () => {
  const one: CampaignEvents = {
    ...EVENTS,
    timeline: { ...EVENTS.timeline, lanes: [{ machineKey: ACTOR.machineKey, buckets: [{ at: '2026-10-24T00:40:00Z', alerts: 1 }] }] },
  };
  const sample = () => screen.getByTestId('timeline-alert-key').querySelector('rect');

  it('draws the alert sample as a circle when each mark of the chart is a circle', () => {
    mount({ events: one });
    const mark = screen.getByTestId('timeline-mark').querySelector('rect');
    expect(num(mark, 'width')).toBe(num(mark, 'height'));
    expect(num(sample(), 'width')).toBe(num(sample(), 'height'));
    expect(num(sample(), 'rx')).toBe(num(sample(), 'width') / 2);
  });

  it('NEGATIVE CONTROL: draws a pill when a mark of the chart is a pill', () => {
    const near = { ...one, timeline: { ...one.timeline, lanes: [{ machineKey: ACTOR.machineKey, buckets: ['24T00:40', '24T00:50', '24T01:00', '29T04:00'].map((t) => ({ at: `2026-10-${t}:00Z`, alerts: 1 })) }] } };
    mount({ events: near });
    const widths = screen.getAllByTestId('timeline-mark').map((m) => num(m.querySelector('rect'), 'width'));
    expect(Math.max(...widths)).toBeGreaterThan(14);
    expect(num(sample(), 'width')).toBeGreaterThan(num(sample(), 'height'));
  });

  it('gives the diamond sample the color of the first stage mark', () => {
    mount();
    const flag = screen.getAllByTestId('timeline-flag').find((f) => f.getAttribute('data-inferred') === 'false');
    expect(fill(screen.getByTestId('timeline-key-proof'))).toBe(fill(flag));
  });
});
