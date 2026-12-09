// The Hunts page reads top to bottom by the work: what needs the analyst,
// the leads that wait on a decision (Leads), what the analytics found
// (Analytic hits), what was pursued (Hunts). Each item appears once.
//
// These tests pin the ANATOMY, because a pixel offset is not something the DOM
// can measure: the order of the blocks, the one-line header, and the composer
// that is a drawer behind one button rather than a band at the top of the page.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { DemoProvider } from '../lib/demo';
import type { HuntRow, HuntStat } from '../lib/types';

const getHuntsMock = vi.hoisted(() => vi.fn());
const getHuntStatsMock = vi.hoisted(() => vi.fn());
const getHuntTemplatesMock = vi.hoisted(() => vi.fn());
const getThreatsMock = vi.hoisted(() =>
  vi.fn().mockResolvedValue({ window: { since: '', until: '' }, rows: [], authorized: [], total: 0 }),
);

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunts: getHuntsMock,
  getHuntStats: getHuntStatsMock,
  getHuntTemplates: getHuntTemplatesMock,
  getHuntSchedules: vi.fn().mockResolvedValue({ schedules: [], masterSwitchEnabled: true }),
  // Quiet state for the two surfaces merge 4 added. With no shadow hits the
  // band renders nothing, so the band count above the toolbar stays 2.
  getShadowHits: vi.fn().mockResolvedValue({ hits: [], unread: 0 }),
  getAnalytics: vi.fn().mockResolvedValue({ analytics: [], counts: {} }),
  // The three surfaces above the list, in their quiet state.
  getAnalyticHits: vi.fn().mockResolvedValue({
    hits: [],
    counts: { all: 0, unread: 0, live: 0, shadow: 0 },
  }),
  getNeedsYou: vi
    .fn()
    .mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0 }),
  getLeads: vi.fn().mockResolvedValue([]),
  getThreats: getThreatsMock,
}));

import { ShellProvider } from '../shell/ShellContext';
import { Hunts, STATUS_COLUMN } from './Hunts';

const ROW: HuntRow = {
  id: 'H1',
  objective: 'Hosts beaconing to rare external IPs',
  kind: 'chat',
  status: 'complete',
  findingCount: 4,
  affectedHosts: 3,
  confidence: 0.7,
  startedBy: 'analyst',
  when: '8m',
  ts: '2026-08-12T10:00:00+00:00',
  chatCount: 0,
};

const STATS: HuntStat[] = [
  { label: 'Hunts', value: '7', sub: 'recent', tone: 'accent' },
  { label: 'Findings', value: '10', sub: 'surfaced', tone: 'warn' },
  { label: 'In progress', value: '1', sub: 'running now', tone: 'sigma' },
];

function renderHunts(path = '/hunts?tab=hunts') {
  getHuntsMock.mockResolvedValue([ROW]);
  getHuntStatsMock.mockResolvedValue(STATS);
  getHuntTemplatesMock.mockResolvedValue([]);
  return render(
    <MemoryRouter initialEntries={[path]}>
      <DemoProvider demo={false}>
        <ShellProvider>
          <Routes>
            <Route path="/hunts" element={<Hunts />} />
          </Routes>
        </ShellProvider>
      </DemoProvider>
    </MemoryRouter>,
  );
}

const follows = (a: Element, b: Element) =>
  Boolean(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);

const composer = () => screen.queryByPlaceholderText(/hunt for beaconing to rare external IPs/i);

describe('Hunts page anatomy', () => {
  // W1: the leads started 1,977 px down a 900 px screen, under twelve hits
  // that waited on nobody. The console has one tab for each job now (design
  // refresh 2026-11-22), and each tab opens on its first rows.
  it('opens each tab on the rows of its job, under the header', async () => {
    const leadsView = renderHunts('/hunts');
    const leads = await screen.findByTestId('leads-strip');
    const stats = screen.getByTestId('hunt-stats-line');
    const tabs = screen.getByRole('tablist');
    expect(follows(stats, tabs)).toBe(true);
    // The leads are the first block under the tabs.
    expect(screen.getByTestId('hunts-panel-leads').firstElementChild?.contains(leads)).toBe(true);
    expect(document.getElementById('analytic-hits')).toBeNull();
    expect(screen.queryByTestId('define-hunt')).toBeNull();
    // The threats and the queue strip are on the Needs you page.
    expect(screen.queryByTestId('confirmed-threats')).toBeNull();
    expect(screen.queryByTestId('needs-you')).toBeNull();
    expect(getThreatsMock).not.toHaveBeenCalled();
    leadsView.unmount();

    const huntsView = renderHunts('/hunts?tab=hunts');
    await screen.findByText(ROW.objective);
    // The hunt section lists the hunts, then states what a hunt is: no
    // explainer comes before the first row (review 2026-12-05, hunt-15).
    const section = screen.getByTestId('define-hunt');
    expect(follows(screen.getByRole('tablist'), section)).toBe(true);
    expect(follows(screen.getByText('Objective'), section)).toBe(true);
    expect(screen.queryByTestId('leads-strip')).toBeNull();
    expect(document.getElementById('analytic-hits')).toBeNull();
    huntsView.unmount();

    renderHunts('/hunts?tab=analytics');
    await screen.findByTestId('define-analytic');
    // What the analytics wrote comes before the table of the analytics.
    const hits = document.getElementById('analytic-hits')!;
    expect(follows(screen.getByRole('tablist'), hits)).toBe(true);
    expect(follows(hits, screen.getByTestId('define-analytic'))).toBe(true);
    expect(screen.queryByTestId('leads-strip')).toBeNull();
  });

  // K7: "No threat observed" wrapped onto two lines in a 100 px column. The
  // longest outcome is now "No threat found, visibility gap".
  it('gives the status column room for the longest one-line outcome', async () => {
    renderHunts();
    await screen.findByText(ROW.objective);
    const header = screen.getByText('Status').parentElement as HTMLElement;
    const columns = header.style.gridTemplateColumns.split(' ');
    // Status, Started, Tags, actions: the status column is fourth from the end.
    expect(columns[columns.length - 4]).toBe(STATUS_COLUMN);
    // Negative control: the old width is gone.
    expect(STATUS_COLUMN).not.toBe('100px');
    // Review 2026-12-05, hunt-13: a floor and a share of the free width. The
    // long outcome wraps under the dot in a narrow window. Review 2026-12-06,
    // hunt-w12: the floor is 120 px, so the objective takes the width.
    // Review 2026-12-06, hunt-x14: the floor is 100 px, and 20 px go to the
    // tags floor.
    // Walk 5, hunt-objects-z2: "No threat found" needs 112 px on one line,
    // so the floor is 120 px. NEGATIVE CONTROL: the floor of 100 px is gone.
    expect(STATUS_COLUMN).toBe('minmax(120px,1fr)');
    expect(STATUS_COLUMN).not.toBe('minmax(100px,1fr)');
  });

  it('heads the hunt list with the shared toolbar', async () => {
    renderHunts();
    await screen.findByText(ROW.objective);

    const page = screen.getByTestId('hunt-stats-line').parentElement!.parentElement!;
    const objectiveHeader = screen.getByText('Objective');
    // The toolbar's own band: walk up from its chip row to the page's child.
    let toolbar = screen.getByTestId('list-toolbar-views') as HTMLElement;
    while (toolbar.parentElement && toolbar.parentElement !== page) {
      toolbar = toolbar.parentElement;
    }
    expect(follows(toolbar, objectiveHeader)).toBe(true);
  });

  it('states the KPI figures on one header line instead of a card band', async () => {
    renderHunts();
    await screen.findByText(ROW.objective);

    // One node carries all three figures — three cards cannot satisfy this.
    // The figures are derived from the windowed rows (ROW: 1 hunt, 4
    // findings, not running), NOT the unwindowed STATS fixture above (7/10/1)
    // — header and table must agree by construction.
    const stats = screen.getByTestId('hunt-stats-line');
    expect(within(stats).getByText('1')).toBeTruthy();
    expect(within(stats).getByText('4')).toBeTruthy();
    expect(within(stats).getByText('0')).toBeTruthy();
    expect(stats.textContent).toMatch(/1 hunt.*4 findings.*0 in progress/);
    // The card band's own sub-labels survive as hover context, not as layout.
    expect(within(stats).getByTitle('4 threat')).toBeTruthy();
  });

  it('keeps no composer on the page', async () => {
    renderHunts();
    await screen.findByText(ROW.objective);
    expect(composer()).toBeNull();
    expect(screen.queryByText('Starters')).toBeNull();
  });

  it('opens the composer in a drawer from the New hunt button', async () => {
    renderHunts();
    await screen.findByText(ROW.objective);

    fireEvent.click(screen.getByRole('button', { name: 'New hunt' }));
    expect(await screen.findByRole('dialog')).toBeTruthy();
    expect(composer()).toBeTruthy();
    expect(screen.getByText('Starters')).toBeTruthy();
  });

  it('opens the composer from the address, and closing it takes the address back', async () => {
    renderHunts('/hunts?new=1');
    await screen.findByText(ROW.objective);
    expect(await screen.findByRole('dialog')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(composer()).toBeNull();
  });
});

// Below 1100px the objective was the only track with no floor, so it took the
// whole shortfall and the row read "Hunt for hosts b…" while Findings and
// Hosts held 100px and 90px for a single digit each. jsdom has no layout
// engine, so the grid template is the check: the objective has the floor and
// the two counters are the tracks that yield.
describe('Hunts list column widths', () => {
  const gridOf = (el: HTMLElement) => el.style.gridTemplateColumns;

  // The objective held the chips until 2026-10-07. The chips moved to the
  // tags column and the objective wraps whole, so the floor dropped from
  // 260px to 170px and the table fits a 1280px window. The objective shows
  // its first sentence since 2026-12-06, and the floor is 160px, so the
  // table fits the card at 1100px (hunt-13).
  // Review 2026-12-06, hunt-w12: at 1100 px the objective held about 150 px
  // and wrapped to 12 lines. The floor is 224px, and the floors still sum to
  // 830px, so the card holds the table at 1100px.
  // Review 2026-12-06, hunt-x14: the objective floor is 200px, and 24px go
  // to the tags floor.
  it('floors the objective at 182px and holds the counters at 64px', async () => {
    renderHunts();
    await screen.findByText(ROW.objective);
    const header = screen.getByText('Objective').parentElement as HTMLElement;
    const template = gridOf(header);
    // The objective takes the largest share of the free width (hunt-13).
    // Walk 5, hunt-objects-z2: the floor is 182px, and 18px go to the status
    // floor.
    expect(template).toContain('minmax(182px,3fr)');
    const floors = Array.from(template.matchAll(/minmax\((\d+)px,[^)]*\)|(\d+)px/g), (m) => Number(m[1] ?? m[2]));
    const tracks = floors.length;
    // The floors, the gaps of 10px and the padding of 32px fit 830px.
    expect(floors.reduce((a, b) => a + b, 0) + (tracks - 1) * 10 + 32).toBeLessThanOrEqual(830);
    // Each row reads from its first line, as the objective does.
    const row = screen.getByText(ROW.objective).closest('.grid') as HTMLElement;
    expect(row.className).toContain('items-start');
    expect(row.className).not.toContain('items-center');
    // Findings and Hosts carry a floor well under their preferred width, so
    // they are the tracks the browser takes the shortfall from.
    // The Findings floor holds its head, so the heads Findings and Hosts do
    // not touch at 1100 px (review 2026-12-06, hunt-x14).
    // Walk 5, hunt-objects-z2: Findings and Hosts grew to 100px and 90px for
    // one digit, and the status track stayed at its floor. Each holds 64px
    // at most now.
    const cols = template.split(' ');
    expect(cols[3]).toBe('64px');
    expect(cols[4]).toBe('minmax(48px,64px)');
    // NEGATIVE CONTROL: the wide counter tracks are gone.
    expect(template).not.toMatch(/minmax\(64px, 100px\)|minmax\(48px, 90px\)/);
    // The row uses the same template as its header. They drifted once.
    expect(gridOf(row)).toBe(template);
  });

  // Review 2026-12-06, hunt-x7 and hunt-x14: at 1100px the tags track held
  // 54px, and a campaign chip of 133px reached under the row actions. A
  // wrapped chip needs 89px for its name, so the tags floor is 96px. jsdom
  // has no layout, so the template and the class of the chip are the check.
  it('floors the tags track at the width of a wrapped campaign chip', async () => {
    renderHunts();
    await screen.findByText(ROW.objective);
    const header = screen.getByText('Objective').parentElement as HTMLElement;
    const columns = gridOf(header).split(' ');
    // Tags, actions: the tags track is second from the end.
    const tags = columns[columns.length - 2];
    const floor = Number(/^minmax\((\d+)px,/.exec(tags)?.[1] ?? 0);
    expect(floor).toBeGreaterThanOrEqual(96);
    // NEGATIVE CONTROL: the old floor of 52px is gone.
    expect(tags).not.toBe('minmax(52px,max-content)');
  });

  // Review 2026-12-07, hunt-y2: each row is its own grid, so a track sized by
  // content took the width of the chips of its row, and a tagged row stood
  // 61px left of its heads. No track of the template reads its content.
  it('sizes no track of the hunt table by its content', async () => {
    renderHunts();
    await screen.findByText(ROW.objective);
    const header = screen.getByText('Objective').parentElement as HTMLElement;
    const template = gridOf(header);
    expect(template).not.toMatch(/max-content|min-content|\bauto\b|fit-content/);
    // NEGATIVE CONTROL: the pattern catches the template of round 5.
    expect('28px minmax(96px,max-content) 56px').toMatch(/max-content|min-content|\bauto\b|fit-content/);
    expect(gridOf(screen.getByText(ROW.objective).closest('.grid') as HTMLElement)).toBe(template);
  });

  // The mockup reads Objective, Started by, Findings, Hosts, Status, Started:
  // who asked comes before what it found, because the first question about a
  // row is whose question it answers.
  it('reads the columns in the order the mockup draws them', async () => {
    renderHunts();
    await screen.findByText(ROW.objective);
    const header = screen.getByText('Objective').parentElement as HTMLElement;
    const words = Array.from(header.children)
      .map((c) => c.textContent?.trim())
      .filter(Boolean);
    expect(words).toEqual(['Objective', 'Started by', 'Findings', 'Hosts', 'Status', 'Started', 'Tags']);
  });
});
