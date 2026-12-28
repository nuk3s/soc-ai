// The graph and the tables of the campaign page in a narrow window and with
// the keyboard (dogfood 1.6.3: CI-14, CI-47 and widths-themes-keys:obs-12).
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { CampaignParty } from '../../lib/api';
import { layoutGraph } from '../../lib/campaignViz';
import { CAMPAIGN, EVENTS, MEMBER } from '../../test/campaign';
import { AttackGraph } from './AttackGraph';
import { CampaignAlerts } from './CampaignAlerts';
import { CampaignFindings } from './CampaignFindings';
import { CampaignMembers } from './CampaignMembers';
import { CampaignParties } from './CampaignParties';

afterEach(() => vi.restoreAllMocks());

/** A window under or over 640 px. */
function phone(on: boolean) {
  vi.spyOn(window, 'matchMedia').mockImplementation(
    (query: string) =>
      ({
        matches: !on,
        media: query,
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
      }) as unknown as MediaQueryList,
  );
}

function box(width: number) {
  vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 0, width, 200));
}

/** Each box that scrolls holds a content of 786 px in a room of `room` px. */
function room(px: number) {
  vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockReturnValue(786);
  vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(px);
}

const TWO_COLUMNS: CampaignParty[] = CAMPAIGN.parties.filter((p) => !p.beyond);

function graph(parties: CampaignParty[] = CAMPAIGN.parties) {
  return render(
    <MemoryRouter>
      <AttackGraph
        parties={parties}
        edges={CAMPAIGN.graph.edges}
        related={{ ...CAMPAIGN.related, sessions: [] }}
        members={CAMPAIGN.members}
        pairs={CAMPAIGN.events?.pairs}
        selection={null}
        onSelect={() => {}}
      />
    </MemoryRouter>,
  );
}

describe('layoutGraph in a narrow room', () => {
  // The room of the graph in a window of 390 px and of 360 px.
  it.each([308, 278])('fits two columns in %i px, with room for the count between them', (width) => {
    const layout = layoutGraph(TWO_COLUMNS, CAMPAIGN.graph.edges, [], width);
    expect(layout.compact).toBe(true);
    expect(layout.width).toBe(width);
    for (const n of layout.nodes) expect(n.x + layout.nodeWidth).toBeLessThanOrEqual(width);
    const [from, to] = [layout.columns[0], layout.columns[1]];
    expect(to.x - (from.x + layout.nodeWidth)).toBeGreaterThanOrEqual(52);
  });

  it('makes a box taller for a long name, and draws no box over another', () => {
    const long = { ...(TWO_COLUMNS.find((p) => p.role === 'target') as CampaignParty), machineKey: 'net:192.0.2.21', name: 'finance-reports-archive-server-02' };
    const layout = layoutGraph([...TWO_COLUMNS, long], CAMPAIGN.graph.edges, [], 308);
    const targets = layout.nodes.filter((n) => n.column === 1).sort((a, b) => a.y - b.y);
    const short = targets.find((n) => n.party?.name === 'web-1');
    const tall = targets.find((n) => n.party?.name === long.name);
    expect(tall?.height).toBeGreaterThan(short?.height as number);
    expect(targets[1].y).toBeGreaterThanOrEqual(targets[0].y + targets[0].height);
    expect(layout.height).toBeGreaterThanOrEqual(targets[1].y + targets[1].height);
  });

  it('keeps the wide boxes in a wide room', () => {
    // NEGATIVE CONTROL.
    const layout = layoutGraph(TWO_COLUMNS, CAMPAIGN.graph.edges, [], 960);
    expect([layout.compact, layout.nodeWidth]).toEqual([false, 196]);
    expect(layout.nodes.map((n) => n.height)).toEqual(layout.nodes.map(() => 46));
  });
});

/** The parts of an arrow that the count labels and the count marks cover: the
 *  heads of the arrows, the other labels and marks, and the machine boxes. */
function covered(container: HTMLElement): string[] {
  type Box = { name: string; x0: number; x1: number; y0: number; y1: number };
  const num = (e: Element, a: string) => Number(e.getAttribute(a));
  const boxes = (id: string): Box[] =>
    [...container.querySelectorAll(`[data-testid=${id}] > rect`)].map((r, i) => ({
      name: `${id} ${i}`,
      x0: num(r, 'x'),
      x1: num(r, 'x') + num(r, 'width'),
      y0: num(r, 'y'),
      y1: num(r, 'y') + num(r, 'height'),
    }));
  const heads: Box[] = [...container.querySelectorAll('[data-testid=graph-link] polygon')].map((p, i) => {
    const points = (p.getAttribute('points') as string).split(' ').map((q) => q.split(',').map(Number));
    const [xs, ys] = [points.map((q) => q[0]), points.map((q) => q[1])];
    return { name: `head ${i}`, x0: Math.min(...xs), x1: Math.max(...xs), y0: Math.min(...ys), y1: Math.max(...ys) };
  });
  const nodes: Box[] = [...container.querySelectorAll<HTMLElement>('[data-testid=graph-node]')].map((n, i) => {
    const [x, y] = [parseFloat(n.style.left), parseFloat(n.style.top)];
    return { name: `node ${i}`, x0: x, x1: x + parseFloat(n.style.width), y0: y, y1: y + parseFloat(n.style.height) };
  });
  const over = [...boxes('graph-link-label'), ...boxes('graph-link-outside')];
  const hits: string[] = [];
  over.forEach((a, i) => {
    for (const b of [...heads, ...nodes, ...over.slice(i + 1)]) {
      if (a.x0 < b.x1 && a.x1 > b.x0 && a.y0 < b.y1 && a.y1 > b.y0) hits.push(`${a.name} covers ${b.name}`);
    }
  });
  return hits;
}

/** Each count that is off the line of its own arrow, or on the line of another. */
function offItsLine(container: HTMLElement): string[] {
  const lines = [...container.querySelectorAll('[data-testid=graph-link][data-related=false]')].map((g) => {
    const path = g.querySelector('path') as SVGPathElement;
    return { half: Number(path.getAttribute('stroke-width')) / 2, points: pointsOf(path.getAttribute('d') as string) };
  });
  const faults: string[] = [];
  container.querySelectorAll('[data-testid=graph-link-label] > rect').forEach((rect, i) => {
    const [x, y, w, h] = ['x', 'y', 'width', 'height'].map((a) => Number(rect.getAttribute(a)));
    lines.forEach(({ half, points }, j) => {
      const grow = i === j ? 0 : half;
      const on = points.some(
        ([px, py]) => px > x - grow && px < x + w + grow && py > y - grow && py < y + h + grow,
      );
      if (i === j ? !on : on) faults.push(`count ${i} ${i === j ? 'is off its line' : `is on line ${j}`}`);
    });
  });
  return faults;
}

/** The points of a path of the graph: M, L and C, each with absolute places. */
function pointsOf(d: string): [number, number][] {
  const out: [number, number][] = [];
  let at: [number, number] = [0, 0];
  for (const [, letter, rest] of d.matchAll(/([MLC])([^MLC]*)/g)) {
    const n = rest.trim().split(/[ ,]+/).map(Number);
    if (letter !== 'M') {
      const [a, b, c, e] = letter === 'L' ? [at, at, [n[0], n[1]], [n[0], n[1]]] : [at, [n[0], n[1]], [n[2], n[3]], [n[4], n[5]]];
      for (let i = 0; i <= 400; i += 1) {
        const [t, u] = [i / 400, 1 - i / 400];
        const mix = (k: number) => u ** 3 * a[k] + 3 * u * u * t * b[k] + 3 * u * t * t * c[k] + t ** 3 * e[k];
        out.push([mix(0), mix(1)]);
      }
    }
    at = [n[n.length - 2], n[n.length - 1]];
  }
  return out;
}

describe('the counts of the arrows in a narrow graph', () => {
  const actor = TWO_COLUMNS.find((p) => p.role === 'actor') as CampaignParty;
  const target = TWO_COLUMNS.find((p) => p.role === 'target') as CampaignParty;
  const some = (base: CampaignParty, name: string, n: number): CampaignParty[] =>
    Array.from({ length: n }, (_, i) => ({ ...base, machineKey: `net:${name}-${i}`, name: `${name}-${i}` }));

  /** Each actor acts on each target, and `far` more hosts follow the first target. */
  function draw(width: number, actors: number, targets: number, far: number, alerts: number | null, marks: boolean) {
    box(width);
    const from = some(actor, 'ws', actors);
    const to = some(target, 'web', targets);
    const next = some({ ...target, beyond: true }, 'db', far);
    const pairs = [
      ...from.flatMap((a) => to.map((b) => [a, b])),
      ...next.map((b) => [to[0], b]),
    ];
    const edges = pairs.map(([a, b], i) => ({
      ...CAMPAIGN.graph.edges[0],
      source: a.machineKey,
      target: b.machineKey,
      alerts: alerts === null ? null : alerts + i,
      runs: 2,
      fromDocuments: alerts === null,
    }));
    const outside = pairs.map(([a, b]) => ({ sourceKey: a.machineKey, targetKey: b.machineKey }));
    return render(
      <MemoryRouter>
        <AttackGraph
          parties={[...from, ...to, ...next]}
          edges={edges as typeof CAMPAIGN.graph.edges}
          related={{ ...CAMPAIGN.related, sessions: [] }}
          members={[]}
          selection={null}
          onSelect={() => {}}
          outside={marks ? (outside as unknown as Parameters<typeof AttackGraph>[0]['outside']) : []}
        />
      </MemoryRouter>,
    );
  }

  const SHAPES = [
    [1, 1, 0], [1, 2, 0], [1, 4, 0], [1, 8, 0], [2, 1, 0], [3, 1, 0], [7, 1, 0],
    [1, 3, 0], [2, 2, 0], [2, 3, 0], [2, 4, 0], [4, 2, 0], [1, 2, 3], [2, 2, 3],
  ];
  // The room of the graph in windows of 360 and 390 px, two rooms near the
  // change to the wide form, and two wide rooms.
  const cases = [278, 308, 480, 690, 880, 1146].flatMap((width) =>
    SHAPES.flatMap(([a, t, f]) => [47, null].flatMap((n) => [false, true].map((m) => [width, a, t, f, n, m] as const))),
  );
  it.each(cases)('puts each count on its own line and on no head: room %i, %i actors, %i targets, %i further, alerts %s, marks %s', (...c) => {
    const { container } = draw(...c);
    const arrows = c[1] * c[2] + c[3];
    expect(container.querySelectorAll('[data-testid=graph-link-label]')).toHaveLength(arrows);
    expect(container.querySelectorAll('[data-testid=graph-link-outside]')).toHaveLength(c[5] ? arrows : 0);
    expect(covered(container)).toEqual([]);
    expect(offItsLine(container)).toEqual([]);
  });

  it('covers no arrow head with a count mark when the graph has too many arrows for the labels', () => {
    const { container } = draw(308, 3, 4, 0, 47, true);
    expect(container.querySelectorAll('[data-testid=graph-link-label]')).toHaveLength(0);
    expect(covered(container)).toEqual([]);
  });

  it('covers no arrow head when two machines act on each other', () => {
    for (const width of [278, 308, 690]) {
      box(width);
      const edge = CAMPAIGN.graph.edges[0];
      const [a, b] = [actor.machineKey, target.machineKey];
      const { container, unmount } = render(
        <MemoryRouter>
          <AttackGraph
            parties={[actor, target]}
            edges={[{ ...edge, source: a, target: b }, { ...edge, source: b, target: a }]}
            related={{ ...CAMPAIGN.related, sessions: [] }}
            members={[]}
            selection={null}
            onSelect={() => {}}
          />
        </MemoryRouter>,
      );
      expect(container.querySelectorAll('[data-testid=graph-link-label]')).toHaveLength(2);
      expect(covered(container)).toEqual([]);
      expect(offItsLine(container)).toEqual([]);
      unmount();
    }
  });

  it('keeps each count on its own line with an arrow past a column and an arrow inside a column', () => {
    const [a0, a1] = some(actor, 'ws', 2);
    const [t0, t1] = some(target, 'web', 2);
    const [far] = some({ ...target, beyond: true }, 'db', 1);
    const edge = CAMPAIGN.graph.edges[0];
    const join = (pairs: CampaignParty[][]) =>
      pairs.map(([a, b], i) => ({ ...edge, source: a.machineKey, target: b.machineKey, alerts: 2 + i }));
    const shapes = [
      { parties: [a0, t0, t1, far], edges: join([[a0, t0], [a0, t1], [t0, far], [a0, far]]) },
      { parties: [a0, t0, t1, far], edges: join([[a0, t0], [t0, t1], [t1, far], [far, a0]]) },
      // The arrow past the middle column ran level through the count of the
      // arrow inside that column (review 3 of campaign-graph).
      { parties: [a0, a1, t0, t1, far], edges: join([[a0, t0], [a1, t0], [t1, a0], [a0, far], [t0, t1]]) },
      { parties: [a0, a1, t0, t1], edges: join([[a0, a1], [a1, a0], [a0, t0], [a1, t0], [t0, t1]]) },
    ];
    for (const width of [278, 308, 480, 690, 1146]) {
      for (const shape of shapes) {
        box(width);
        const { container, unmount } = render(
          <MemoryRouter>
            <AttackGraph
              {...shape}
              related={{ ...CAMPAIGN.related, sessions: [] }}
              members={[]}
              selection={null}
              onSelect={() => {}}
            />
          </MemoryRouter>,
        );
        expect(container.querySelectorAll('[data-testid=graph-link-label]')).toHaveLength(shape.edges.length);
        expect(covered(container)).toEqual([]);
        expect(offItsLine(container)).toEqual([]);
        unmount();
      }
    }
  });

  it('makes room for a count of seven digits', () => {
    for (const width of [278, 1146]) {
      const { container, unmount } = draw(width, 2, 2, 0, 1234567, false);
      expect(covered(container)).toEqual([]);
      expect(offItsLine(container)).toEqual([]);
      unmount();
    }
  });

  it('keeps two columns whole at 360 px when each of two actors acts on two targets', () => {
    draw(278, 2, 2, 0, 47, false);
    expect(screen.queryByTestId('graph-scroll-cue')).toBeNull();
  });
});

describe('the scroll box of the attack graph', () => {
  it('states the scroll and has a tab stop when three columns do not fit', () => {
    box(308);
    room(308);
    graph();
    expect(screen.getByTestId('graph-scroll-cue').textContent).toBe(
      'The graph is wider than the window. Scroll it sideways to read the rest.',
    );
    const region = screen.getByRole('region', { name: 'Attack graph. Scroll the chart sideways.' });
    expect(region).toHaveAttribute('tabindex', '0');
    expect(screen.getByTestId('graph-scroll-fade')).toBeInTheDocument();
  });

  it('has a fade at the left edge only when a part lies past it', () => {
    box(308);
    room(308);
    graph();
    expect(screen.queryByTestId('graph-scroll-fade-left')).toBeNull();
    const region = screen.getByTestId('attack-graph-scroll');
    region.scrollLeft = 40;
    fireEvent.scroll(region);
    expect(screen.getByTestId('graph-scroll-fade-left')).toBeInTheDocument();
  });

  it('states nothing when two columns fit', () => {
    // NEGATIVE CONTROL.
    box(308);
    graph(TWO_COLUMNS);
    expect(screen.queryByTestId('graph-scroll-cue')).toBeNull();
    expect(screen.getByTestId('attack-graph-scroll')).not.toHaveAttribute('tabindex');
    // The narrow box keeps the filter button and the mark of the count.
    expect(screen.getAllByTestId('graph-node-filter')).toHaveLength(2);
    expect(screen.getByTestId('graph-link-label').textContent).toBe('47 alerts');
  });
});

describe('the filter button that removes no row', () => {
  it('wears a tone of 3 to 1 and no hover tone (D-10)', () => {
    graph();
    const off = screen.getAllByTestId('graph-node-filter').filter((b) => b.getAttribute('aria-disabled') === 'true');
    expect(off.length).toBeGreaterThan(0);
    for (const b of off) {
      expect(b.className).toContain('text-border-input');
      expect(b.className).not.toContain('text-ghost');
      expect(b.className).not.toContain('hover:');
      expect(b).toHaveAttribute('title', expect.stringContaining('The filter removes no row.'));
    }
  });
});

describe('the investigations of a campaign in a narrow window', () => {
  const members = [{ ...MEMBER, verdictDiffers: false }];
  const mount = () =>
    render(
      <MemoryRouter>
        <CampaignMembers
          members={members}
          parties={CAMPAIGN.parties}
          embedded
          writes={{ campaignId: 1, onChanged: () => {} }}
        />
      </MemoryRouter>,
    );

  it('draws each investigation as a block, with the verdict under the name', () => {
    phone(true);
    mount();
    expect(screen.queryByRole('table')).toBeNull();
    const row = screen.getByTestId('member-run-seed');
    expect(row.tagName).toBe('LI');
    const order = [
      within(row).getByRole('link', { name: 'ET EXPLOIT PHP file upload' }),
      within(row).getByText('True positive'),
      within(row).getByTestId('impact-chip'),
      within(row).getByTestId('member-stage'),
      within(row).getByText(/2026-10-24/),
      within(row).getByText('Alert'),
      within(row).getByText('First confirmed attack'),
      within(row).getByTestId('member-exclude'),
    ];
    for (let i = 1; i < order.length; i += 1) {
      expect(order[i - 1].compareDocumentPosition(order[i]) & Node.DOCUMENT_POSITION_FOLLOWING, String(i)).toBeTruthy();
    }
    fireEvent.click(within(row).getByTestId('member-exclude'));
    expect(within(row).getByTestId('member-exclude-confirm')).toBeInTheDocument();
    expect(within(row).queryByTestId('member-exclude')).toBeNull();
  });

  it('keeps the table in a wide window', () => {
    // NEGATIVE CONTROL.
    phone(false);
    mount();
    expect(screen.getByRole('table')).toBe(screen.getByTestId('campaign-members'));
    expect(screen.getByTestId('member-run-seed').tagName).toBe('TR');
  });
});

describe('the tables of a campaign that are wider than the panel', () => {
  const finding = { ...MEMBER, kind: 'finding' as const, verdictDiffers: false };
  const TABLES = [
    ['Investigations', <CampaignMembers members={CAMPAIGN.members} parties={CAMPAIGN.parties} embedded />],
    ['Findings', <CampaignFindings members={[finding]} />],
    ['Machines', <CampaignParties parties={CAMPAIGN.parties} embedded />],
    ['Alerts', <CampaignAlerts pairs={EVENTS.pairs} parties={CAMPAIGN.parties} />],
  ] as const;

  it.each(TABLES)('gives %s a tab stop, a role and a name', (name, table) => {
    room(340);
    render(<MemoryRouter>{table}</MemoryRouter>);
    const region = screen.getByRole('region', { name: `${name}. Scroll the table sideways.` });
    expect(region).toHaveAttribute('tabindex', '0');
    expect(within(region).getByRole('table')).toBeInTheDocument();
  });

  it.each(TABLES)('gives %s no tab stop when it fits', (_name, table) => {
    // NEGATIVE CONTROL.
    room(786);
    render(<MemoryRouter>{table}</MemoryRouter>);
    expect(screen.getByRole('table')).toBeInTheDocument();
    expect(screen.queryByRole('region')).toBeNull();
  });
});
