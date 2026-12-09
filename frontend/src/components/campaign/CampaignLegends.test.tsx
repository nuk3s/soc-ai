// Each mark style of the timeline and of the attack graph of a campaign has a
// legend entry, and each legend entry has a mark on the picture (browser walk
// of the merged console, 2026-11-23, O9).
//
// Campaign 1: each alert mark of 10.99.0.40 wore Reconnaissance, even the mark
// of 3 alerts before the first proof. The graph drew the arrow of 903 alerts
// grey, "No proven stage", and no text stated the rule of the color of an
// alert mark. The marks of 30 and 266 alerts drew no count, so the counts on
// screen summed to 601 of 903. The dot of the stage on the node 10.99.0.30
// had no legend entry.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { CampaignChange, CampaignDetail, CampaignEvents } from '../../lib/api';
import { TIMELINE_ALERT_KEY, TIMELINE_COLOR_RULE } from '../../lib/campaignWords';
import { forbiddenWords } from '../../test/analystWords';
import { ACTOR, CAMPAIGN, EVENTS, TARGET, edge } from '../../test/campaign';
import { AttackGraph } from './AttackGraph';
import { CampaignTimeline } from './CampaignTimeline';

/** The marks of the walk, five times over: 40 buckets on one axis. A mark
 *  has no room for a count beside it. */
const HOURLY: CampaignEvents = {
  ...EVENTS,
  alerts: 4500,
  timeline: {
    bucketSeconds: 600,
    lanes: [
      {
        machineKey: ACTOR.machineKey,
        buckets: Array.from({ length: 40 }, (_, i) => ({
          at: new Date(Date.parse('2026-10-24T01:00:00Z') + i * 3_600_000).toISOString(),
          alerts: [3, 30, 266, 10, 270, 5, 270, 46][i % 8],
        })),
      },
    ],
  },
};

function timeline(events: CampaignEvents | undefined = HOURLY, changes: CampaignChange[] = []) {
  return render(
    <CampaignTimeline
      events={events}
      members={CAMPAIGN.members}
      parties={CAMPAIGN.parties}
      ladder={CAMPAIGN.ladder}
      changes={changes}
      selection={null}
      onSelect={() => {}}
    />,
  );
}

function graph(c: CampaignDetail = CAMPAIGN) {
  return render(
    <MemoryRouter>
      <AttackGraph
        parties={c.parties}
        edges={c.graph.edges}
        related={{ ...c.related, sessions: [] }}
        members={c.members}
        pairs={c.events?.pairs}
        selection={null}
        onSelect={() => {}}
      />
    </MemoryRouter>,
  );
}

describe('the timeline of a campaign', () => {
  it('states the count of each alert mark, on the mark or in its title', () => {
    timeline();
    const marks = screen.getAllByTestId('timeline-mark');
    expect(marks.length).toBeGreaterThan(2);
    let drawnSum = 0;
    let total = 0;
    for (const mark of marks) {
      const n = Number(mark.getAttribute('data-alerts'));
      const drawn = [...mark.querySelectorAll('text')].some((t) => t.textContent === n.toLocaleString());
      const title = mark.querySelector(':scope > title')?.textContent ?? '';
      expect([n, drawn || title.includes(`${n.toLocaleString()} alert`)]).toEqual([n, true]);
      // Walk 3, objects-x7: a mark of more than one alert with no room joins
      // a neighbor, so its count draws. Only a mark of one alert can stay a
      // plain dot.
      if (n > 1) expect([n, drawn]).toEqual([n, true]);
      total += n;
      if (drawn) drawnSum += n;
    }
    // The numbers on screen add to the alerts of the marks of more than one.
    const ones = marks.filter((m) => m.getAttribute('data-alerts') === '1').length;
    expect(drawnSum).toBeGreaterThanOrEqual(total - ones);
  });

  it('gives a title only to a mark that draws no count', () => {
    // NEGATIVE CONTROL: a mark with its count on screen gets no second tooltip.
    timeline(EVENTS, []);
    for (const mark of screen.getAllByTestId('timeline-mark')) {
      const n = Number(mark.getAttribute('data-alerts'));
      const drawn = [...mark.querySelectorAll('text')].some((t) => t.textContent === n.toLocaleString());
      expect([n, Boolean(mark.querySelector(':scope > title'))]).toEqual([n, !drawn]);
    }
  });

  it('keys the alert mark and states the rule of its color', () => {
    timeline();
    expect(screen.getAllByTestId('timeline-mark').length).toBeGreaterThan(0);
    const key = screen.getByTestId('timeline-alert-key');
    expect(key).toHaveTextContent(TIMELINE_ALERT_KEY);
    expect(screen.getByTestId('timeline-color-rule')).toHaveTextContent(TIMELINE_COLOR_RULE);
    expect(TIMELINE_COLOR_RULE).toBe(
      'The color of an alert mark is the highest stage that the alert investigations of its machine prove. ' +
        'A finding inside the mark can raise the stage.',
    );
    expect(forbiddenWords(key.parentElement as HTMLElement)).toEqual([]);
    // The key of the stage marks is a separate key in the same row.
    expect(screen.getByTestId('timeline-mark-key')).not.toContainElement(key);
  });

  it('lists each stage of the marks and the flags, and no other stage', () => {
    timeline();
    const drawn = new Set(
      [
        ...screen.getAllByTestId('timeline-mark'),
        ...screen.queryAllByTestId('timeline-flag'),
      ].map((m) => m.getAttribute('data-stage') ?? 'none'),
    );
    const legend = screen.getByTestId('stage-legend');
    const keyed = new Set([...legend.querySelectorAll('[data-stage]')].map((e) => e.getAttribute('data-stage')));
    expect(keyed).toEqual(drawn);
  });

  it('draws no key of the alert mark without a mark', () => {
    // NEGATIVE CONTROL: a campaign with no alert event draws no timeline and no key.
    timeline({ ...EVENTS, timeline: { bucketSeconds: 600, lanes: [] } });
    expect(screen.queryAllByTestId('timeline-mark')).toHaveLength(0);
    expect(screen.queryByTestId('timeline-alert-key')).toBeNull();
  });
});

describe('the attack graph of a campaign', () => {
  it('keys the dot of the stage on a node when a node draws one', () => {
    graph();
    const dots = screen.getAllByTestId('node-stage');
    expect(dots.length).toBeGreaterThan(0);
    const entry = screen.getByTestId('legend-reached');
    expect(entry).toHaveTextContent('Stage reached on the machine');
    // The entry draws a dot in the color of a dot of the graph.
    const swatch = entry.querySelector('[data-mark="reached"]') as HTMLElement;
    expect(dots.map((d) => d.style.background)).toContain(swatch.style.background);
  });

  it('draws no key of the dot when no node has a stage', () => {
    // NEGATIVE CONTROL: arrows with no proven stage give no node a dot.
    graph({ ...CAMPAIGN, graph: { edges: CAMPAIGN.graph.edges.map((e) => ({ ...e, stage: null })) } });
    expect(screen.queryAllByTestId('node-stage')).toHaveLength(0);
    expect(screen.queryByTestId('legend-reached')).toBeNull();
  });

  it('keys the dotted arrow of an alert document only when the graph draws one', () => {
    const docs: CampaignDetail = {
      ...CAMPAIGN,
      graph: {
        edges: [
          ...CAMPAIGN.graph.edges,
          edge(TARGET.machineKey, 'net:192.0.2.30', { runs: 0, stage: null, fromDocuments: true }),
        ],
      },
    };
    const view = graph(docs);
    const dotted = screen
      .getAllByTestId('graph-link')
      .filter((l) => l.querySelector('path')?.getAttribute('stroke-dasharray') === '1 6');
    expect(dotted.length).toBeGreaterThan(0);
    expect(screen.getByTestId('legend-documents')).toHaveTextContent('From the alert document of a finding');
    view.unmount();
    // NEGATIVE CONTROL: no dotted arrow, no entry.
    graph();
    expect(
      screen.getAllByTestId('graph-link').some((l) => l.querySelector('path')?.getAttribute('stroke-dasharray') === '1 6'),
    ).toBe(false);
    expect(screen.queryByTestId('legend-documents')).toBeNull();
  });
});
