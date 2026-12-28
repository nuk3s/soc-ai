// The graphics of an authorized campaign: the attack graph marks a listed
// machine with a shield. A pair keeps the color of its stage, and a count
// mark in the danger tone states the investigations beyond the authorization.
// The timeline draws the period as a band and marks the create, the expiry
// and the revoke.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { CampaignAuthorizationRecord, CampaignChange, CampaignDetail } from '../../lib/api';
import { OUTSIDE_COLOR, stageColor } from '../../lib/campaignViz';
import { utcStamp } from '../../lib/timeRange';
import { forbiddenWords } from '../../test/analystWords';
import {
  AUTHORIZATION,
  BEYOND_RUN,
  CAMPAIGN_AUTHORIZED,
  EVENTS,
  TARGET,
  expiryIn,
} from '../../test/campaign';
import { AttackGraph } from './AttackGraph';
import { CampaignTimeline } from './CampaignTimeline';

function graph(c: CampaignDetail, authorization = c.authorization, outside = c.beyond) {
  render(
    <MemoryRouter>
      <AttackGraph
        parties={c.parties}
        edges={c.graph.edges}
        related={c.related}
        members={c.members}
        pairs={c.events?.pairs}
        selection={null}
        onSelect={() => {}}
        authorization={authorization}
        outside={outside}
      />
    </MemoryRouter>,
  );
}

/** The events with a lane for web-1 on 2026-10-29, where it acts on 192.0.2.30. */
const EVENTS_TWO_LANES = {
  ...EVENTS,
  timeline: {
    ...EVENTS.timeline,
    lanes: [...EVENTS.timeline.lanes, { machineKey: TARGET.machineKey, buckets: [{ at: '2026-10-29T08:00:00Z', alerts: 2 }] }],
  },
};

function timeline(authorization: Partial<CampaignAuthorizationRecord> | null, changes?: CampaignChange[]) {
  return render(
    <CampaignTimeline
      events={EVENTS_TWO_LANES}
      members={CAMPAIGN_AUTHORIZED.members}
      parties={CAMPAIGN_AUTHORIZED.parties}
      ladder={CAMPAIGN_AUTHORIZED.ladder}
      changes={changes ?? CAMPAIGN_AUTHORIZED.changes}
      selection={null}
      onSelect={() => {}}
      authorization={authorization ? { ...AUTHORIZATION, ...authorization } : null}
    />,
  );
}

const nodeOf = (name: string) =>
  screen.getAllByTestId('graph-node').find((n) => n.textContent?.includes(name)) as HTMLElement;

describe('the attack graph of an authorized campaign', () => {
  it('marks each listed machine with a shield and no other machine', () => {
    graph(CAMPAIGN_AUTHORIZED);
    expect(within(nodeOf('actor-a')).getByRole('img', { name: 'Listed in the authorization' })).toBeInTheDocument();
    expect(within(nodeOf('web-1')).getByTestId('node-listed')).toBeInTheDocument();
    // NEGATIVE CONTROL: 192.0.2.30 is no listed machine.
    expect(within(nodeOf('192.0.2.30')).queryByTestId('node-listed')).toBeNull();
    expect(screen.getByTestId('legend-listed')).toHaveTextContent('Listed in the authorization');
  });

  it('keeps the stage color of a pair and states the investigations beyond the authorization as a count mark', () => {
    graph(CAMPAIGN_AUTHORIZED);
    const links = screen.getAllByTestId('graph-link').filter((g) => g.getAttribute('data-related') === 'false');
    const out = links.filter((g) => g.getAttribute('data-outside') === 'true');
    expect(out).toHaveLength(1);
    // One investigation does not paint the pair: the arrow keeps its stage.
    const edge = CAMPAIGN_AUTHORIZED.graph.edges.find(
      (e) => e.source === BEYOND_RUN.sourceKey && e.target === BEYOND_RUN.targetKey,
    );
    expect(edge).toBeDefined();
    expect(out[0].querySelector('path')).toHaveAttribute('stroke', stageColor(edge?.stage ?? null));
    expect(out[0].querySelector('path')).not.toHaveAttribute('stroke', OUTSIDE_COLOR);
    expect(
      within(out[0]).getByRole('button', { name: /Beyond the authorization: 1 investigation\.$/ }),
    ).toBeInTheDocument();
    // The count mark is the one mark in the danger tone.
    const marks = screen.getAllByTestId('graph-link-outside');
    expect(marks).toHaveLength(1);
    expect(marks[0]).toHaveAttribute('data-count', '1');
    expect(marks[0].querySelector('rect')).toHaveAttribute('fill', OUTSIDE_COLOR);
    expect(marks[0].querySelector('text')).toHaveTextContent('1');
    expect(marks[0].querySelector('title')).toHaveTextContent('Beyond the authorization: 1 investigation.');
    // No count label wears the danger tone.
    for (const label of screen.getAllByTestId('graph-link-label')) {
      expect(label.querySelector('rect')).not.toHaveAttribute('stroke', OUTSIDE_COLOR);
      expect(label.querySelector('text')?.getAttribute('class')).not.toContain('fill-danger');
    }
    // NEGATIVE CONTROL: the arrow of actor-a to web-1 keeps the color of its stage.
    const inside = links.find((g) => g.getAttribute('data-outside') === 'false') as Element;
    expect(inside.querySelector('path')).toHaveAttribute('stroke', stageColor('action'));
    expect(forbiddenWords(screen.getByTestId('attack-graph'))).toEqual([]);
  });

  it('counts each investigation beyond the authorization of one pair', () => {
    const second = { ...BEYOND_RUN, runId: 'run-beyond-2', why: 'machine' as const };
    graph(CAMPAIGN_AUTHORIZED, CAMPAIGN_AUTHORIZED.authorization, [BEYOND_RUN, second]);
    const marks = screen.getAllByTestId('graph-link-outside');
    expect(marks).toHaveLength(1);
    expect(marks[0]).toHaveAttribute('data-count', '2');
    expect(marks[0].querySelector('title')).toHaveTextContent('Beyond the authorization: 2 investigations.');
  });

  it('holds each mark of the graph in the key of the authorization, and no other', () => {
    // The count mark is on the graph, so the key holds it with the same color.
    graph(CAMPAIGN_AUTHORIZED);
    expect(screen.getAllByTestId('graph-link-outside').length).toBeGreaterThan(0);
    expect(screen.getByTestId('legend-outside')).toHaveTextContent('Investigations beyond the authorization');
    expect(screen.getByTestId('legend-outside-mark').getAttribute('style')).toContain(OUTSIDE_COLOR);
    expect(screen.getAllByTestId('node-listed').length).toBeGreaterThan(0);
    expect(screen.getByTestId('legend-listed')).toBeInTheDocument();
    // The key holds no danger line: the graph draws no arrow in the danger tone.
    for (const g of screen.getAllByTestId('graph-link')) {
      expect(g.querySelector('path')).not.toHaveAttribute('stroke', OUTSIDE_COLOR);
    }
  });

  it('draws no shield for a revoked authorization and no danger with no investigation outside', () => {
    // NEGATIVE CONTROL: a mark that the graph does not draw is not in the key.
    graph(CAMPAIGN_AUTHORIZED, { ...AUTHORIZATION, state: 'revoked' }, []);
    expect(screen.queryAllByTestId('node-listed')).toHaveLength(0);
    expect(screen.queryByTestId('legend-listed')).toBeNull();
    expect(screen.queryByTestId('legend-outside')).toBeNull();
    expect(screen.queryByTestId('graph-link-outside')).toBeNull();
    for (const g of screen.getAllByTestId('graph-link')) expect(g).toHaveAttribute('data-outside', 'false');
  });
});

describe('the timeline of an authorized campaign', () => {
  it('draws the period as a band from the first event to the expiry and marks the expiry', () => {
    timeline({});
    const band = screen.getByTestId('timeline-period');
    expect(band).toHaveAttribute(
      'aria-label',
      expect.stringContaining('The period of the authorization Red team test: 2026-10-24 00:40'),
    );
    const marks = screen.getAllByTestId('timeline-decision');
    expect(marks.map((m) => m.getAttribute('data-type'))).toContain('decided');
    const expiry = marks.find((m) => m.getAttribute('data-type') === 'expiry') as HTMLElement;
    expect(expiry).toHaveAttribute('aria-label', `${utcStamp(AUTHORIZATION.expiresAt)}: The authorization Red team test expires.`);
    // The create and the expiry are after the activity. Each mark sits at the
    // right edge of the lane "Decisions", the create first, and names its time.
    const created = marks.find((m) => m.getAttribute('data-type') === 'decided') as Element;
    expect(Number(created.getAttribute('data-x'))).toBeLessThanOrEqual(Number(expiry.getAttribute('data-x')));
    expect(marks.indexOf(created as HTMLElement)).toBeLessThan(marks.indexOf(expiry));
    // The edge names the count. The hover of the newest mark, the expiry,
    // states its time: the decision in force states it too (objects-w5).
    expect(within(expiry).getByTestId('timeline-decision-label')).toHaveTextContent('after the activity.');
    expect(expiry.querySelector('title')).toHaveTextContent(`${utcStamp(AUTHORIZATION.expiresAt)}`);
  });

  it('names the time of a past expiry after the activity, at the right edge', () => {
    const expiresAt = '2026-11-14T22:00:00Z';
    timeline({ state: 'expired', expiresAt });
    const expiry = screen.getAllByTestId('timeline-decision').find((m) => m.getAttribute('data-type') === 'expiry') as HTMLElement;
    // The create and the expiry share the right edge. The edge names the
    // count on the newest mark, the expiry (objects-r2). Its hover states
    // its time (objects-w5).
    expect(within(expiry).getByTestId('timeline-decision-label').textContent).toBe(
      // The expiry is no decision (objects-f14).
      '1 decision and 1 other mark after the activity.',
    );
    expect(expiry.querySelector('title')).toHaveTextContent('2026-11-14 22:00 UTC');
    expect(expiry.querySelector('line')).toBeNull();
  });

  it('draws a past expiry inside the activity at its time on the axis', () => {
    // NEGATIVE CONTROL: a mark inside the activity keeps its place and its line.
    const expiresAt = '2026-10-26T12:00:00Z';
    timeline({ state: 'expired', expiresAt });
    const expiry = screen.getAllByTestId('timeline-decision').find((m) => m.getAttribute('data-type') === 'expiry') as HTMLElement;
    expect(within(expiry).getByTestId('timeline-decision-label').textContent).toBe('Expired');
    expect(expiry.querySelector('line')).not.toBeNull();
  });

  it('ends the band at the revoke and marks the revoke', () => {
    const revokeAt = '2026-11-15T09:00:00Z';
    const changes: CampaignChange[] = [
      { id: 30, type: 'reopened', at: revokeAt, detail: { cause: 'revoked', by: 'analyst-2' } },
      ...(CAMPAIGN_AUTHORIZED.changes ?? []),
    ];
    timeline({ state: 'revoked', expiresAt: expiryIn(7) }, changes);
    expect(screen.getByTestId('timeline-period')).toHaveAttribute(
      'aria-label',
      expect.stringContaining('to 2026-11-15 09:00 UTC'),
    );
    const marks = screen.getAllByTestId('timeline-decision');
    const revoke = marks.find((m) => m.getAttribute('data-type') === 'reopened') as Element;
    expect(revoke).toHaveAttribute(
      'aria-label',
      '2026-11-15 09:00 UTC: analyst-2 revoked the authorization. The campaign waits on a decision again.',
    );
    // NEGATIVE CONTROL: a revoke before the expiry ends the period, so the expiry has no mark.
    expect(marks.some((m) => m.getAttribute('data-type') === 'expiry')).toBe(false);
  });

  it('names the band of the period in the key, in the color of the band (CI-13)', () => {
    timeline({});
    const key = screen.getByTestId('timeline-key-period');
    expect(key).toHaveTextContent(/^Period of the authorization$/);
    // The band takes no pointer, so the key carries its words and its times.
    expect(key.title).toBe(screen.getByTestId('timeline-period').querySelector('title')?.textContent);
    expect(key.title).toContain('The period of the authorization Red team test: 2026-10-24 00:40');
    const fills = (e: Element) => [...e.querySelectorAll('rect')].map((r) => r.getAttribute('fill'));
    expect(fills(key)).toEqual(fills(screen.getByTestId('timeline-period')));
    expect(screen.queryByTestId('timeline-key-since')).toBeNull();
    expect(forbiddenWords(key)).toEqual([]);
  });

  it('holds no entry of a period that is outside the axis', () => {
    // NEGATIVE CONTROL: the period starts after the last event.
    timeline({ startsAt: '2026-11-15T09:00:00Z' });
    expect(screen.queryByTestId('timeline-period')).toBeNull();
    expect(screen.queryByTestId('timeline-key-period')).toBeNull();
  });

  it('draws no band with no authorization', () => {
    // NEGATIVE CONTROL.
    timeline(null);
    expect(screen.queryByTestId('timeline-period')).toBeNull();
    expect(screen.queryByTestId('timeline-key-period')).toBeNull();
  });
});
