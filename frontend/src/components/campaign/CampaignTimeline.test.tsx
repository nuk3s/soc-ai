import { fireEvent, render, screen, within } from '@testing-library/react';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import type { CampaignChange, CampaignEvents, CampaignLadderStep, CampaignMember } from '../../lib/api';
import { FLAG_KEY } from '../../lib/campaignWords';
import { forbiddenWords } from '../../test/analystWords';
import { ACTOR, CAMPAIGN, CASE_AT, CASE_CHANGES, CLOSED_CHANGES, EVENTS, TARGET } from '../../test/campaign';
import { CampaignTimeline, edgeMarkWords } from './CampaignTimeline';
import type { CampaignSelection } from './selection';
import { withLocalTime } from '../../lib/timeRange';

/** The timeline with the selection state of the page around it. */
function mount(
  events: CampaignEvents | undefined = EVENTS,
  members: CampaignMember[] = CAMPAIGN.members,
  changes?: CampaignChange[],
) {
  const onSelect = vi.fn();
  function Harness() {
    const [selection, setSelection] = useState<CampaignSelection | null>(null);
    return (
      <CampaignTimeline
        events={events}
        members={members}
        parties={CAMPAIGN.parties}
        ladder={CAMPAIGN.ladder}
        changes={changes}
        selection={selection}
        onSelect={(next) => {
          onSelect(next);
          setSelection(next);
        }}
      />
    );
  }
  const view = render(<Harness />);
  return { onSelect, ...view };
}

/** The events with a second lane: web-1 sends alert events to 192.0.2.30. */
const TWO_LANES: CampaignEvents = {
  ...EVENTS,
  timeline: {
    ...EVENTS.timeline,
    lanes: [
      { machineKey: TARGET.machineKey, buckets: [{ at: '2026-10-29T08:00:00Z', alerts: 2 }] },
      ...EVENTS.timeline.lanes,
    ],
  },
};

const marks = () => screen.getAllByTestId('timeline-mark');
const markButton = (i: number) => within(marks()[i]).getByRole('button');

describe('CampaignTimeline', () => {
  it('draws one lane for each machine with alert events, the actors first', () => {
    mount(TWO_LANES);
    const lanes = screen.getAllByTestId('timeline-lane');
    expect(lanes.map((l) => l.getAttribute('data-lane'))).toEqual([ACTOR.machineKey, TARGET.machineKey]);
    expect(screen.getByText('actor-a')).toBeInTheDocument();
    expect(screen.getByText('web-1')).toBeInTheDocument();
  });

  it('draws one flag for each reached stage', () => {
    mount();
    const flags = screen.getAllByTestId('timeline-flag');
    const reached = CAMPAIGN.ladder.filter((s) => s.reached).map((s) => s.stage);
    expect(flags.map((f) => f.getAttribute('data-stage'))).toEqual(reached);
    // NEGATIVE CONTROL: a stage that the campaign did not reach has no flag.
    expect(flags.some((f) => f.getAttribute('data-stage') === 'access')).toBe(false);
  });

  // N11: the Access mark sat at the first proof of the stage itself, and the
  // ladder stated an earlier "by" time from a later stage. The hover of the
  // mark states both.
  it('states the earlier "by" time of a held stage in the hover of its mark', () => {
    const ladder = CAMPAIGN.ladder.map((s) =>
      s.stage === 'reconnaissance'
        ? { ...s, heldBy: { at: '2026-10-24T00:10:00Z', stage: 'attempt' as const } }
        : s,
    );
    render(
      <CampaignTimeline
        events={EVENTS}
        members={CAMPAIGN.members}
        parties={CAMPAIGN.parties}
        ladder={ladder}
        selection={null}
        onSelect={() => {}}
      />,
    );
    const flags = screen.getAllByTestId('timeline-flag');
    const held = flags.find((f) => f.getAttribute('data-stage') === 'reconnaissance')!;
    expect(held).toHaveAccessibleName(
      'Reconnaissance by 2026-10-24 00:10:00 UTC. Attempt needs this stage and has proof at this time. ' +
        'First proof of this stage itself: 2026-10-24 00:40:00 UTC.',
    );
    // The hover adds the local time. The name for a screen reader does not.
    expect(held.querySelector('title')?.textContent).toBe(withLocalTime(held.getAttribute('aria-label')!));
    expect(held.querySelector('title')?.textContent).toMatch(/ Local times: /);
    // Negative control: a stage with no earlier hold states its own time only.
    const own = flags.find((f) => f.getAttribute('data-stage') === 'attempt')!;
    expect(own).toHaveAccessibleName('Attempt: 2026-10-24 01:11:05 UTC.');
  });

  // Usability study 2026-11-22, C6: the Access mark sat at its own first
  // proof of 11-12, after "Action on the target" of 10-28. The ladder stated
  // "Access by 10-28". The stage mark now sits at the inferred time.
  const withAccess = (access: Partial<CampaignLadderStep>): CampaignLadderStep[] =>
    CAMPAIGN.ladder.map((s) => (s.stage === 'access' ? { ...s, ...access } : s));
  const ACTION_AT = '2026-10-28T22:44:56Z';
  const HELD_ACCESS = {
    reached: true,
    firstAt: '2026-10-28T23:30:00Z',
    members: 1,
    heldBy: { at: ACTION_AT, stage: 'action' as const },
  };
  const timeline = (ladder: CampaignLadderStep[]) =>
    render(
      <CampaignTimeline
        events={EVENTS}
        members={CAMPAIGN.members}
        parties={CAMPAIGN.parties}
        ladder={ladder}
        selection={null}
        onSelect={() => {}}
      />,
    );
  const flagOf = (stage: string) =>
    screen.getAllByTestId('timeline-flag').find((f) => f.getAttribute('data-stage') === stage) as HTMLElement;
  const xOf = (el: Element) => Number(el.querySelector('rect')?.getAttribute('x'));

  it('draws an inferred stage at the time a later stage proves it, and its own proof as a second mark', () => {
    timeline(withAccess(HELD_ACCESS));
    const access = flagOf('access');
    const action = flagOf('action');
    expect(access).toHaveAttribute('data-inferred', 'true');
    expect(access.querySelector('rect')).toHaveAttribute('data-mark', 'inferred');
    expect(access.querySelector('rect')?.getAttribute('stroke-dasharray')).toBeTruthy();
    expect(access.querySelector('line')?.getAttribute('stroke-dasharray')).toBeTruthy();
    // The two stage marks sit at one time: Access no longer shows after Action.
    expect(xOf(access)).toBeCloseTo(xOf(action), 1);
    // The hover sentence stays.
    expect(access).toHaveAccessibleName(
      'Access by 2026-10-28 22:44:56 UTC. Action on the target needs this stage and has proof at this time. ' +
        'First proof of this stage itself: 2026-10-28 23:30:00 UTC.',
    );
    // The own first proof is a second, smaller mark to the right, with no name.
    const proofs = screen.getAllByTestId('timeline-flag-proof');
    expect(proofs.map((f) => f.getAttribute('data-stage'))).toEqual(['access']);
    expect(proofs[0].querySelector('rect')).toHaveAttribute('data-mark', 'own');
    expect(proofs[0]).toHaveAccessibleName('Access. First proof of this stage itself: 2026-10-28 23:30:00 UTC.');
    expect(Number(proofs[0].querySelector('rect')?.getAttribute('x'))).toBeGreaterThan(xOf(access));
    expect(proofs[0].querySelector('text')).toBeNull();
    // NEGATIVE CONTROL: a stage with no earlier hold keeps the solid mark at its own proof.
    expect(action).toHaveAttribute('data-inferred', 'false');
    expect(action.querySelector('rect')).toHaveAttribute('data-mark', 'proof');
    expect(action.querySelector('line')?.getAttribute('stroke-dasharray')).toBeNull();
  });

  it('draws a stage with no proof of its own at the inferred time, with no second mark', () => {
    timeline(withAccess({ reached: false, firstAt: null, heldBy: { at: ACTION_AT, stage: 'action' } }));
    const access = flagOf('access');
    expect(access).toHaveAttribute('data-inferred', 'true');
    expect(access).toHaveAccessibleName(
      'Access by 2026-10-28 22:44:56 UTC. Action on the target needs this stage and has proof at this time. ' +
        'No investigation proves this stage itself.',
    );
    expect(screen.queryByTestId('timeline-flag-proof')).toBeNull();
  });

  it('keeps the mark at the own proof when the hold is not earlier', () => {
    // NEGATIVE CONTROL: a hold at a later time moves no mark.
    timeline(withAccess({ ...HELD_ACCESS, firstAt: '2026-10-28T22:00:00Z' }));
    const access = flagOf('access');
    expect(access).toHaveAttribute('data-inferred', 'false');
    expect(access).toHaveAccessibleName('Access: 2026-10-28 22:00:00 UTC.');
    expect(screen.queryByTestId('timeline-flag-proof')).toBeNull();
  });

  it('holds each stage mark type of the chart in the key, and no other', () => {
    const typesOnChart = () =>
      [
        ...new Set(
          [...document.querySelectorAll('[data-testid="timeline-flag"] rect, [data-testid="timeline-flag-proof"] rect')].map(
            (r) => r.getAttribute('data-mark'),
          ),
        ),
      ].sort();
    const typesInKey = () =>
      [...document.querySelectorAll('[data-testid^="timeline-key-"]')]
        .map((e) => (e.getAttribute('data-testid') ?? '').replace('timeline-key-', ''))
        .sort();
    const cases: [CampaignLadderStep[], string[]][] = [
      // Each stage at its own proof: one mark type.
      [CAMPAIGN.ladder, ['proof']],
      // One inferred stage with its own proof beside the proven stages.
      [withAccess(HELD_ACCESS), ['inferred', 'own', 'proof']],
      // An inferred stage with no proof of its own: no second mark.
      [withAccess({ reached: false, firstAt: null, heldBy: { at: ACTION_AT, stage: 'action' } }), ['inferred', 'proof']],
    ];
    for (const [ladder, types] of cases) {
      const view = timeline(ladder);
      expect(typesOnChart()).toEqual(types);
      expect(typesInKey()).toEqual(types);
      // The key draws the same mark as the chart for each type.
      for (const type of types) {
        const key = screen.getByTestId(`timeline-key-${type}`).querySelector('rect');
        expect(key).toHaveAttribute('data-mark', type);
      }
      expect(forbiddenWords(screen.getByTestId('timeline-mark-key'))).toEqual([]);
      view.unmount();
    }
    expect(FLAG_KEY).toEqual({
      proof: 'First proof of a stage',
      inferred: 'Inferred time of a stage',
      own: 'First proof of an inferred stage',
    });
  });

  it('shows no key of the stage marks when the chart draws no stage mark', () => {
    // NEGATIVE CONTROL: no mark on the chart, no entry in the key.
    timeline(CAMPAIGN.ladder.map((s) => ({ ...s, reached: false, firstAt: null, heldBy: null })));
    expect(screen.queryByTestId('timeline-flag')).toBeNull();
    expect(screen.queryByTestId('timeline-mark-key')).toBeNull();
  });

  it('states the alert sum of a mark and joins the buckets of one evening', () => {
    mount();
    // The buckets of 00:40 and 01:10 are one mark of 12 + 31 alerts. The bucket four days later is its own.
    expect(marks().map((m) => m.getAttribute('data-alerts'))).toEqual(['43', '4']);
    expect(within(marks()[0]).getByText('43')).toBeInTheDocument();
    expect(markButton(0)).toHaveAccessibleName('actor-a: 43 alerts, 2026-10-24 00:40 to 01:20 UTC. Attempt.');
    // A mark of one bucket states its count beside it.
    expect(within(marks()[1]).getByText('4')).toBeInTheDocument();
    // NEGATIVE CONTROL: the marks hold every alert event of the timeline and no investigation count.
    expect(marks().reduce((n, m) => n + Number(m.getAttribute('data-alerts')), 0)).toBe(EVENTS.alerts);
  });

  it('colors a mark by the stage of the lane, by a finding inside its span, or gray', () => {
    mount(TWO_LANES);
    const stages = marks().map((m) => [m.closest('[data-lane]')?.getAttribute('data-lane'), m.getAttribute('data-stage')]);
    expect(stages).toEqual([
      // The alerts of actor-a prove an attempt. No finding is inside the span.
      [ACTOR.machineKey, 'attempt'],
      // The web shell finding at 22:44:56 is inside the span and proves action on the target.
      [ACTOR.machineKey, 'action'],
      // web-1 has no alert investigation and no finding inside the span.
      [TARGET.machineKey, 'none'],
    ]);
    expect(within(marks()[2]).getByRole('button')).toHaveAccessibleName(
      'web-1: 2 alerts, 2026-10-29 08:00 to 08:10 UTC. No proven stage. No investigation in this span.',
    );
  });

  it('selects the investigations of the machine inside the span of a mark, and clears them on a second click', () => {
    const { onSelect } = mount();
    fireEvent.click(markButton(0));
    expect(onSelect).toHaveBeenLastCalledWith({
      kind: 'runs',
      runIds: ['run-actor', 'run-seed', 'run-session'],
      label: 'actor-a, 2026-10-24 00:40 to 01:20 UTC',
      span: {
        lane: ACTOR.machineKey,
        from: Date.parse('2026-10-24T00:40:00Z'),
        to: Date.parse('2026-10-24T01:20:00Z'),
      },
    });
    // The other mark dims.
    expect(marks()[1]).toHaveAttribute('opacity', '0.35');
    expect(marks()[0]).toHaveAttribute('opacity', '1');
    fireEvent.click(markButton(0));
    expect(onSelect).toHaveBeenLastCalledWith(null);
  });

  // Walk 3, objects-x5: a press on a mark with no investigation selected 0
  // rows and scrolled the page to an empty fold. It now selects nothing, and
  // the hover says why.
  it('selects nothing for a mark that holds no investigation, and says so in the hover', () => {
    const { onSelect } = mount(TWO_LANES);
    fireEvent.click(markButton(2));
    expect(onSelect).not.toHaveBeenCalled();
    expect(markButton(2)).toHaveAccessibleName(/No investigation in this span\.$/);
    fireEvent.focus(markButton(2));
    expect(screen.getByTestId('timeline-no-investigation')).toHaveTextContent('No investigation in this span.');
    fireEvent.blur(markButton(2));
    // NEGATIVE CONTROL: a mark with an investigation selects it and says no such thing.
    fireEvent.click(markButton(1));
    expect(onSelect).toHaveBeenLastCalledWith(expect.objectContaining({ runIds: ['run-shell'] }));
    expect(markButton(1)).not.toHaveAccessibleName(/No investigation/);
  });

  it('states the alerts of a mark and the stage that a finding inside it proves', () => {
    mount();
    fireEvent.focus(markButton(1));
    const tip = screen.getByTestId('timeline-tooltip');
    expect(tip).toHaveTextContent('2026-10-28 22:40 to 22:50 UTC');
    expect(tip).toHaveTextContent('4 alerts of actor-a');
    expect(within(tip).getByTestId('timeline-proved')).toHaveTextContent('soc-ai proved: Action on the target');
    expect(tip).toHaveTextContent('Command execution through the web shell');
    fireEvent.blur(markButton(1));
    // NEGATIVE CONTROL: a mark with no finding inside states no proof and no title.
    fireEvent.focus(markButton(0));
    const first = screen.getByTestId('timeline-tooltip');
    expect(first).toHaveTextContent('43 alerts of actor-a');
    expect(within(first).queryByTestId('timeline-proved')).toBeNull();
    expect(first).not.toHaveTextContent('Command execution');
  });

  it('states where the marks come from for the grid and for the stored events', () => {
    const { unmount } = mount();
    expect(screen.getByTestId('timeline-note')).toHaveTextContent(
      'The marks count the alerts of the grid. Times are in UTC. Drag across the chart to zoom in.',
    );
    unmount();
    mount({ ...EVENTS, source: 'stored', records: null });
    expect(screen.getByTestId('timeline-note')).toHaveTextContent(
      'soc-ai could not read the grid. The marks count the alerts that its investigations hold. ' +
        'Times are in UTC. Drag across the chart to zoom in.',
    );
  });

  it('zooms in on a drag and shows the whole period again on the button', () => {
    mount();
    expect(screen.queryByRole('button', { name: 'Show the whole period' })).toBeNull();
    expect(marks()).toHaveLength(2);
    const surface = screen.getByTestId('timeline-surface');
    // The plot starts at 148 px and spans about five days in 912 px. The
    // buckets of 00:40 and 01:10 on 2026-10-24 sit near 174 and 178 px.
    fireEvent.pointerDown(surface, { clientX: 165, pointerId: 1 });
    fireEvent.pointerMove(surface, { clientX: 185, pointerId: 1 });
    fireEvent.pointerUp(surface, { clientX: 185, pointerId: 1 });
    const reset = screen.getByRole('button', { name: 'Show the whole period' });
    // The zoom leaves the bucket of 2026-10-28 out and splits the two buckets of 2026-10-24.
    expect(marks().map((m) => m.getAttribute('data-alerts'))).toEqual(['12', '31']);
    fireEvent.click(reset);
    expect(screen.queryByRole('button', { name: 'Show the whole period' })).toBeNull();
    expect(marks().map((m) => m.getAttribute('data-alerts'))).toEqual(['43', '4']);
  });

  // A sideways swipe scrolls the chart on a phone. The swipe also started the
  // zoom, and the band stayed on the chart when the browser took the pointer.
  it('starts no zoom on a touch, and a cancel of the pointer clears the band', () => {
    mount();
    const surface = screen.getByTestId('timeline-surface');
    const rects = () => surface.parentElement!.querySelectorAll('rect[stroke="rgb(var(--accent) / 0.5)"]').length;
    fireEvent.pointerDown(surface, { clientX: 165, pointerId: 1, pointerType: 'touch' });
    fireEvent.pointerMove(surface, { clientX: 400, pointerId: 1, pointerType: 'touch' });
    expect(rects()).toBe(0);
    fireEvent.pointerDown(surface, { clientX: 165, pointerId: 2, pointerType: 'pen' });
    fireEvent.pointerMove(surface, { clientX: 400, pointerId: 2, pointerType: 'pen' });
    expect(rects()).toBe(1);
    fireEvent.pointerCancel(surface, { pointerId: 2, pointerType: 'pen' });
    expect(rects()).toBe(0);
    fireEvent.pointerUp(surface, { pointerId: 2, pointerType: 'pen' });
    expect(screen.queryByTestId('timeline-reset')).toBeNull();
  });

  // NEGATIVE CONTROL: a click with no drag does not zoom.
  it('does not zoom on a click of the surface', () => {
    mount();
    const surface = screen.getByTestId('timeline-surface');
    fireEvent.pointerDown(surface, { clientX: 300, pointerId: 1 });
    fireEvent.pointerUp(surface, { clientX: 300, pointerId: 1 });
    expect(screen.queryByRole('button', { name: 'Show the whole period' })).toBeNull();
  });

  it('renders nothing with no events, with a source of none, or with an empty timeline', () => {
    for (const events of [
      undefined,
      { ...EVENTS, source: 'none' as const },
      { ...EVENTS, timeline: { bucketSeconds: 600, lanes: [] } },
      { ...EVENTS, timeline: { bucketSeconds: 600, lanes: [{ machineKey: ACTOR.machineKey, buckets: [] }] } },
    ]) {
      // A direct render: the default of mount() would fill in the events.
      const { container, unmount } = render(
        <CampaignTimeline
          events={events}
          members={CAMPAIGN.members}
          parties={CAMPAIGN.parties}
          ladder={CAMPAIGN.ladder}
          selection={null}
          onSelect={() => {}}
        />,
      );
      expect(container).toBeEmptyDOMElement();
      unmount();
    }
  });

  // NEGATIVE CONTROL: the marks come from the events. Investigations with no time do not remove them.
  it('draws the marks when no investigation has a time', () => {
    mount(EVENTS, CAMPAIGN.members.map((m) => ({ ...m, eventAt: null })));
    expect(marks().map((m) => m.getAttribute('data-alerts'))).toEqual(['43', '4']);
    expect(marks().map((m) => m.getAttribute('data-stage'))).toEqual(['none', 'none']);
  });
});

describe('CampaignTimeline decisions', () => {
  it('marks each decision and each reopen on the time axis, oldest first', () => {
    mount(EVENTS, CAMPAIGN.members, CLOSED_CHANGES);
    const markers = screen.getAllByTestId('timeline-decision');
    expect(markers.map((m) => m.getAttribute('data-type'))).toEqual(['decided', 'reopened', 'decided']);
    expect(markers.map((m) => m.getAttribute('aria-label'))).toEqual([
      '2026-10-30 10:00 UTC: analyst-2 closed the campaign. Reason: Accepted risk.',
      '2026-11-02 08:00 UTC: A later event opened the campaign again.',
      '2026-11-14 21:00 UTC: admin closed the campaign. Reason: Test that is over.',
    ]);
    // Each decision is after the activity of 2026-10-24 to 2026-10-28. Each
    // mark sits at the right edge of the lane "Decisions". The marks of one
    // edge share one name on the newest mark: the count. The edge named the
    // oldest four and hid the newest (review 2026-12-06, objects-r2). The
    // name stated the newest time too, and the reopen time then showed four
    // times in one screen (walk 2026-12-06, objects-w5). The hover of the
    // newest mark states its time.
    expect(screen.getAllByTestId('timeline-decision-label').map((m) => m.textContent)).toEqual([
      '3 decisions after the activity.',
    ]);
    const named = screen.getAllByTestId('timeline-decision').filter((m) => m.querySelector('[data-testid=timeline-decision-label]'));
    expect(named.map((m) => m.getAttribute('aria-label'))).toEqual([
      '2026-11-14 21:00 UTC: admin closed the campaign. Reason: Test that is over.',
    ]);
    expect(screen.getByTestId('timeline-band-decisions')).toHaveTextContent('Decisions');
    expect(screen.getByTestId('timeline-decision-lane')).toBeInTheDocument();
  });

  // C7 (usability study 2026-11-22): the axis covered each decision, and a
  // short campaign was one dot on a long axis. The axis fits the activity.
  it('keeps the axis on the activity, and puts a later close at the right edge', () => {
    mount(EVENTS, CAMPAIGN.members, CLOSED_CHANGES);
    const svg = screen.getByTestId('campaign-timeline').querySelector('svg') as SVGSVGElement;
    const width = Number(svg.getAttribute('width'));
    const xs = screen.getAllByTestId('timeline-decision').map((m) => Number(m.getAttribute('data-x')));
    // Each decision is after the activity. The marks of one color share one
    // place at the edge, the closes and the reopen (CI2-06), inside the plot.
    expect(new Set(xs).size).toBe(2);
    expect(Math.max(...xs)).toBeLessThanOrEqual(width - 20);
    for (const m of screen.getAllByTestId('timeline-decision')) {
      expect(m).toHaveAttribute('data-clamped', 'true');
      // A mark at the edge draws no line down the lanes: its time is not on the axis.
      expect(m.querySelector('line')).toBeNull();
    }
    // The marks of the alert events use the width of the plot: the last mark
    // sits in the right half.
    const markXs = screen.getAllByTestId('timeline-mark').map((m) => Number(m.querySelector('rect')?.getAttribute('x')));
    expect(Math.max(...markXs)).toBeLessThan(Math.min(...xs));
    expect(Math.max(...markXs)).toBeGreaterThan(width / 2);
  });

  // NEGATIVE CONTROL: a decision inside the activity sits at its time, with a line.
  it('draws a decision inside the activity at its time', () => {
    const inside: CampaignChange = {
      id: 50,
      type: 'decided',
      at: '2026-10-26T12:00:00Z',
      detail: { decision: 'closed', reason: 'accepted_risk', by: 'analyst-2' },
    };
    mount(EVENTS, CAMPAIGN.members, [inside]);
    const mark = screen.getByTestId('timeline-decision');
    expect(mark).toHaveAttribute('data-clamped', 'false');
    expect(mark.querySelector('line')).not.toBeNull();
    expect(within(mark).getByTestId('timeline-decision-label').textContent).toBe('Closed');
  });

  it('draws no marker for the other changes, nor with no changes', () => {
    const others = CLOSED_CHANGES.filter((c) => c.type !== 'decided' && c.type !== 'reopened');
    const { unmount } = mount(EVENTS, CAMPAIGN.members, others);
    expect(screen.queryAllByTestId('timeline-decision')).toEqual([]);
    unmount();
    mount();
    expect(screen.queryAllByTestId('timeline-decision')).toEqual([]);
  });

  it('marks a reopen by an analyst with the name of the analyst', () => {
    const byAnalyst: CampaignChange = { id: 20, type: 'reopened', at: '2026-11-15T09:00:00Z', detail: { cause: 'analyst', by: 'admin' } };
    mount(EVENTS, CAMPAIGN.members, [byAnalyst]);
    const markers = screen.getAllByTestId('timeline-decision');
    expect(markers).toHaveLength(1);
    expect(markers[0]).toHaveAttribute('aria-label', '2026-11-15 09:00 UTC: admin opened the campaign again.');
  });
});

describe('CampaignTimeline case', () => {
  it('marks the case and each comment of soc-ai, oldest first', () => {
    mount(EVENTS, CAMPAIGN.members, CASE_CHANGES);
    const markers = screen.getAllByTestId('timeline-decision');
    // The request and the refusal are no marks: the Changes fold states them.
    expect(markers.map((m) => m.getAttribute('data-type'))).toEqual(['case', 'case_comment', 'case_comment']);
    expect(markers.map((m) => m.getAttribute('aria-label'))).toEqual([
      '2026-11-15 09:00 UTC: analyst-2 opened the case case-0c41 in Security Onion with 21 alerts.',
      '2026-11-15 22:10 UTC: soc-ai added a comment to the case case-0c41 for a higher stage.',
      '2026-11-16 07:30 UTC: soc-ai added a comment to the case case-0c41 for a new machine.',
    ]);
    // A comment is a smaller round mark. The case is a square, as a decision.
    expect(markers.map((m) => (m.querySelector('circle') ? 'circle' : 'square'))).toEqual(['square', 'circle', 'circle']);
    const labels = screen.getAllByTestId('timeline-decision-label').map((m) => m.textContent);
    // Each mark is after the activity. The edge names the count (objects-r2,
    // objects-w5).
    // A comment is no decision, so the count agrees with Order of events
    // (review 2026-12-06, objects-f14).
    expect(labels).toEqual(['1 decision and 2 comments after the activity.']);
  });

  it('draws one mark for a case that the server states twice', () => {
    const decided: CampaignChange = { id: 40, type: 'decided', at: CASE_AT, detail: { decision: 'case', by: 'analyst-2' } };
    const { unmount } = mount(EVENTS, CAMPAIGN.members, [decided, ...CASE_CHANGES]);
    expect(screen.getAllByTestId('timeline-decision').map((m) => m.getAttribute('data-type'))).toEqual([
      'case',
      'case_comment',
      'case_comment',
    ]);
    unmount();
    // NEGATIVE CONTROL: a case decision with no case change keeps its mark.
    mount(EVENTS, CAMPAIGN.members, [decided]);
    const markers = screen.getAllByTestId('timeline-decision');
    expect(markers.map((m) => m.getAttribute('data-type'))).toEqual(['decided']);
    expect(screen.getAllByTestId('timeline-decision-label').map((m) => m.textContent)).toEqual([
      'Case, later at 2026-11-15 09:00 UTC',
    ]);
  });
});

// Brand screenshot product.png: an axis of 08:45 to 09:00 with the mark
// "Hunt: new activity 2026-12-21 14:59 UTC" at its right edge. The axis fits
// the activity on purpose (C7), so a later mark sits at the edge. One such
// mark now names its side, and reads as no time on the axis.
describe('edgeMarkWords', () => {
  it('names the side of one mark at an edge', () => {
    expect(edgeMarkWords('Hunt: new activity', 'after', '2026-12-21 14:59 UTC')).toBe(
      'Hunt: new activity, later at 2026-12-21 14:59 UTC',
    );
    expect(edgeMarkWords('Closed', 'before', '2026-10-01 10:00 UTC')).toBe('Closed, earlier at 2026-10-01 10:00 UTC');
  });
});

// Walk 2026-12-22, held-flows-11: the ticks read 05:15 and 05:20 with no zone
// and no date. The zone stood in the closed fold under the chart only.
describe('the zone of the time axis', () => {
  const at = (...times: string[]): CampaignEvents => ({
    ...EVENTS,
    timeline: {
      ...EVENTS.timeline,
      lanes: [{ machineKey: ACTOR.machineKey, buckets: times.map((t) => ({ at: t, alerts: 1 })) }],
    },
  });

  it('names the date and the zone beside the ticks when no tick states a date', () => {
    mount(at('2026-10-29T05:15:00Z', '2026-10-29T05:23:00Z'));
    expect(screen.getByTestId('timeline-axis-zone').textContent).toBe('2026-10-29 UTC');
  });

  it('names the zone alone when the ticks state the dates', () => {
    mount(at('2026-10-29T22:00:00Z', '2026-10-30T02:00:00Z'));
    expect(screen.getByTestId('campaign-timeline').querySelector('svg')).toHaveTextContent('10-30 00:00');
    expect(screen.getByTestId('timeline-axis-zone').textContent).toBe('UTC');
  });
});
