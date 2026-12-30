// The legend of the timeline holds each type of mark that the chart draws,
// and no other (dogfood 1.6.3, CI-13). The legend drew the alert mark as a
// gray pill beside an orange mark. It named no square, and the row
// "Decisions" held "Hunt: new activity".
import { render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { CampaignChange, CampaignHuntAnswer } from '../../lib/api';
import { AUTHORIZATION, CAMPAIGN, CAMPAIGN_AUTHORIZED, CASE_CHANGES, CLOSED_CHANGES, EVENTS } from '../../test/campaign';
import { CampaignTimeline } from './CampaignTimeline';

const HUNT: CampaignHuntAnswer = {
  huntId: 'hunt-1',
  outcome: 'new_activity',
  huntAt: '2026-10-29T10:00:00Z',
  findings: [],
} as unknown as CampaignHuntAnswer;

function mount(changes: CampaignChange[], answer: CampaignHuntAnswer | null = null, authorized = false) {
  return render(
    <CampaignTimeline
      events={EVENTS}
      members={CAMPAIGN.members}
      parties={CAMPAIGN.parties}
      ladder={CAMPAIGN.ladder}
      changes={changes}
      answer={answer}
      authorization={authorized ? AUTHORIZATION : null}
      selection={null}
      onSelect={() => {}}
    />,
  );
}

const marks = () => screen.queryAllByTestId('timeline-decision');
const squareKeys = () => screen.queryAllByTestId('timeline-key-square');
const commentKey = () => screen.queryByTestId('timeline-key-comment');
/** The colors of the marks of one shape on the chart. */
const fills = (shape: 'rect' | 'circle') =>
  marks().flatMap((m) => [...m.querySelectorAll(`:scope > ${shape}`)].map((e) => e.getAttribute('fill')));

describe('the legend of the timeline', () => {
  it('draws the alert sample in the color of the first alert mark', () => {
    mount([]);
    const first = screen.getAllByTestId('timeline-mark')[0].querySelector('rect')?.getAttribute('fill');
    const sample = screen.getByTestId('timeline-alert-key').querySelector('rect')?.getAttribute('fill');
    expect(sample).toBe(first);
  });

  it.each([
    ['a close', CLOSED_CHANGES, null, false, ['Decision', 'Opened again'], 'Decisions'],
    ['a hunt', [], HUNT, false, ['Hunt'], 'Decisions and hunts'],
    ['a close and a hunt', CLOSED_CHANGES, HUNT, false, ['Decision', 'Opened again', 'Hunt'], 'Decisions and hunts'],
    ['an authorization', CAMPAIGN_AUTHORIZED.changes, null, true, ['Decision or expiry'], 'Decisions'],
    ['an authorization and a hunt', CAMPAIGN_AUTHORIZED.changes, HUNT, true, ['Decision or expiry', 'Hunt'], 'Decisions and hunts'],
  ] as const)('names the square of %s', (_name, changes, answer, authorized, words, row) => {
    mount([...(changes ?? [])], answer, authorized);
    expect(fills('rect').length).toBeGreaterThan(0);
    expect([...squareKeys().map((k) => k.textContent)].sort()).toEqual([...words].sort());
    // One sample for each color of the chart, and no other (CI2-06).
    expect(new Set(squareKeys().map((k) => k.querySelector('rect')?.getAttribute('fill')))).toEqual(new Set(fills('rect')));
    expect(screen.getByTestId('timeline-band-decisions').textContent).toBe(row);
    // No comment on the chart, so no entry of one.
    expect(fills('circle')).toEqual([]);
    expect(commentKey()).toBeNull();
  });

  it('names the circle of a comment by soc-ai', () => {
    mount(CASE_CHANGES);
    expect(fills('circle').length).toBeGreaterThan(0);
    expect(commentKey()?.textContent).toBe('Comment by soc-ai');
    expect(fills('circle')).toContain(commentKey()?.querySelector('circle')?.getAttribute('fill'));
    expect(squareKeys().map((k) => k.textContent)).toEqual(['Case']);
  });

  it('holds no square and no circle on a campaign with no decision and no hunt', () => {
    // NEGATIVE CONTROL.
    mount([]);
    expect(marks()).toEqual([]);
    expect(squareKeys()).toEqual([]);
    expect(commentKey()).toBeNull();
  });
});

describe('the scroll box of the timeline', () => {
  afterEach(() => vi.restoreAllMocks());
  const wide = (width: number) =>
    vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 0, width, 200));

  it('has a tab stop, a role and a name when the chart is wider', () => {
    wide(308);
    mount([]);
    const box = screen.getByRole('region', { name: 'Timeline. Scroll the chart sideways.' });
    expect(box).toBe(screen.getByTestId('campaign-timeline-scroll'));
    expect(box).toHaveAttribute('tabindex', '0');
    expect(screen.getByTestId('timeline-scroll-cue')).toBeInTheDocument();
  });

  it('opens on its first mark, one time (WK-11)', () => {
    wide(308);
    // One bucket sits in the middle of the axis, past the first view.
    const one = {
      ...EVENTS,
      timeline: { ...EVENTS.timeline, lanes: [{ ...EVENTS.timeline.lanes[0], buckets: [EVENTS.timeline.lanes[0].buckets[0]] }] },
    };
    const chart = (changes: CampaignChange[]) => (
      <CampaignTimeline
        events={one}
        members={[]}
        parties={CAMPAIGN.parties}
        ladder={[]}
        changes={changes}
        selection={null}
        onSelect={() => {}}
      />
    );
    const view = render(chart([]));
    const box = screen.getByTestId('campaign-timeline-scroll');
    const x = Number(screen.getByTestId('timeline-mark').querySelector('rect')?.getAttribute('x'));
    // 148 px of names, then 24 px of room.
    expect(box.scrollLeft).toBeCloseTo(x - 148 - 24, 0);
    expect(box.scrollLeft).toBeGreaterThan(0);
    // A later read of the data does not move the chart under the analyst.
    box.scrollLeft = 3;
    view.rerender(chart(CLOSED_CHANGES));
    expect(box.scrollLeft).toBe(3);
  });

  it('has none of them when the chart fits', () => {
    // NEGATIVE CONTROL.
    wide(1100);
    mount([]);
    const box = screen.getByTestId('campaign-timeline-scroll');
    expect(box).not.toHaveAttribute('tabindex');
    expect(box).not.toHaveAttribute('role');
    expect(box.scrollLeft).toBe(0);
    expect(screen.queryByTestId('timeline-scroll-cue')).toBeNull();
  });
});
