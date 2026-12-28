// The time filter of the Hunts page scopes each block (lab round 2026-11-22,
// WI1). The filter sat above the hunt list, the fifth block, and only that
// list took it. The confirmed threats and the hits read 7 days, and the lead
// tabs read every age (study 2026-11-22, D5).
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { DemoProvider } from '../lib/demo';

const getThreatsMock = vi.hoisted(() =>
  vi.fn().mockResolvedValue({ window: { since: '', until: '' }, rows: [], authorized: [], total: 0 }),
);
const getAnalyticHitsMock = vi.hoisted(() =>
  vi.fn().mockResolvedValue({ hits: [], counts: { all: 0, unread: 0, live: 0, shadow: 0 } }),
);
const getLeadsMock = vi.hoisted(() => vi.fn().mockResolvedValue([]));
const listSavedViewsMock = vi.hoisted(() => vi.fn().mockResolvedValue([]));
const getNeedsYouMock = vi.hoisted(() =>
  vi.fn().mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0 }),
);
// One counts read at any age, and one in the window of the page. The window
// answers 1 for each status and the read at any age answers 2, so each tab
// shows which read it took.
const getLeadCountsMock = vi.hoisted(() =>
  vi.fn().mockImplementation(async (q?: { since?: string }) => ({
    entity: null,
    counts: Object.fromEntries(
      ['needs_decision', 'in_progress', 'closed', 'fleet_condition', 'all'].map((status) => [
        status,
        { status, entity: null, total: q?.since ? 1 : 2 },
      ]),
    ),
  })),
);

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunts: vi.fn().mockResolvedValue([]),
  getHuntStats: vi.fn().mockResolvedValue([]),
  getHuntTemplates: vi.fn().mockResolvedValue([]),
  getHuntSchedules: vi.fn().mockResolvedValue({ schedules: [], masterSwitchEnabled: true }),
  getShadowHits: vi.fn().mockResolvedValue({ hits: [], unread: 0 }),
  getAnalytics: vi.fn().mockResolvedValue({ analytics: [], counts: {} }),
  getAnalyticHits: getAnalyticHitsMock,
  getNeedsYou: vi.fn().mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0 }),
  getNeedsYouCount: getNeedsYouMock,
  getLeads: getLeadsMock,
  getLeadCounts: getLeadCountsMock,
  getThreats: getThreatsMock,
  getMe: vi.fn().mockResolvedValue({ signed_in: true, username: 'casey', role: 'admin' }),
  listSavedViews: listSavedViewsMock,
}));

import { ShellProvider } from '../shell/ShellContext';
import { Hunts } from './Hunts';

function renderHunts(path = '/hunts') {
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

/** How far back from now a sent `since` reaches, in hours. */
const hoursBack = (since: string) => (Date.now() - Date.parse(since)) / 3_600_000;

beforeEach(() => {
  getThreatsMock.mockClear();
  getAnalyticHitsMock.mockClear();
  getLeadsMock.mockClear();
  getLeadCountsMock.mockClear();
});

describe('the time filter of the Hunts page', () => {
  it('sits in the header of each tab, and states what it scopes on that tab', async () => {
    // The Leads tab on Needs decision states no note: the head of the list
    // states the window of its count (review 2026-12-05, hunt-7).
    const notes: [string, RegExp | null][] = [
      ['/hunts', null],
      ['/hunts?tab=hunts', /^The filter sets the window of the hunt list and of the counts above\.$/],
      ['/hunts?tab=analytics', /^The filter sets the window of the hits and of the table of the analytics\./],
    ];
    for (const [path, note] of notes) {
      const view = renderHunts(path);
      const filter = await screen.findByTestId('hunts-window');
      expect(follows(screen.getByTestId('hunt-stats-line'), filter)).toBe(true);
      expect(follows(filter, screen.getByRole('tablist'))).toBe(true);
      if (note) expect(screen.getByTestId('hunts-window-note').textContent).toMatch(note);
      else expect(screen.queryByTestId('hunts-window-note')).toBeNull();
      view.unmount();
    }
  });

  // Review R19: the note of the Leads tab read "The filter sets the window of
  // the closed leads." on each tab of the strip. The tab Fleet condition reads
  // the window too, and the leads of one host read no window. The All tab
  // reads the window too (bulk plan, decision 45): the two tabs of open work
  // state "at any age" on screen.
  it('states what the filter scopes on the tab of the strip on screen', async () => {
    // A tab of open work states no note: the head of the list states "at
    // any age" (review 2026-12-05, hunt-7).
    const OPEN_WORK = null;
    const WINDOWED =
      'The filter sets the window of this tab. A lead shows when its newest observation or its dismissal is in the window. ' +
      'The tabs Needs decision and In progress show each lead at any age.';
    const notes: [string, string | null][] = [
      ['/hunts', OPEN_WORK],
      ['/hunts?leads=in_progress', OPEN_WORK],
      ['/hunts?leads=closed', WINDOWED],
      ['/hunts?leads=fleet_condition', WINDOWED],
      ['/hunts?leads=all', WINDOWED],
      [
        '/hunts?lead_entity=10.20.30.5&leads=all#leads',
        'The filter does not change the leads of one host. Each tab shows the leads of the host at any age.',
      ],
    ];
    for (const [path, note] of notes) {
      const view = renderHunts(path);
      await screen.findByTestId('hunts-window');
      expect([path, screen.queryByTestId('hunts-window-note')?.textContent ?? null]).toEqual([path, note]);
      view.unmount();
    }
  });

  // Review R43: the tab labels "7 need a decision" and "5 unread" count at any
  // age, and the label of the Hunts tab beside them states its window. No text
  // on the Hunts tab stated the window of the two counts.
  it('states the window of the counts of any age on the tab labels', async () => {
    getNeedsYouMock.mockResolvedValue({ unread_shadow_hits: 5, leads_needing_decision: 7, total: 12 });
    renderHunts('/hunts?tab=hunts&range=24h');
    const leads = await screen.findByTestId('hunts-tab-leads');
    // The label is the name and one count. The hover states the window
    // (review 2026-12-05, hunt-7).
    await waitFor(() => expect(leads).toHaveTextContent(/^Leads7$/));
    expect(leads.getAttribute('title')).toContain('7 leads need a decision, at any age.');
    expect(screen.getByTestId('hunts-tab-leads-count')).toHaveAttribute('title', '7 leads need a decision, at any age.');
    expect(screen.getByTestId('hunts-tab-unread')).toHaveTextContent('5 unread');
    // NEGATIVE CONTROL: the Hunts label keeps the window of the page.
    expect(screen.getByTestId('hunts-tab-hunts')).toHaveTextContent(/^Hunts0$/);
    expect(screen.getByTestId('hunts-tab-hunts-count').getAttribute('title')).toMatch(/24 hours|24h/);
    getNeedsYouMock.mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0 });
  });

  it('sends the window of the page to the hits of the Analytics tab', async () => {
    renderHunts('/hunts?tab=analytics&range=24h');
    await waitFor(() => expect(getAnalyticHitsMock).toHaveBeenCalled());
    const hits = getAnalyticHitsMock.mock.calls[0][0];
    expect(hoursBack(hits.since)).toBeCloseTo(24, 1);
    expect(hits.days).toBeUndefined();
    expect((await screen.findByTestId('analytic-hits-window')).textContent).toContain('last 24 hours');
    // The threat block left the console, so the page asks for no threats.
    expect(getThreatsMock).not.toHaveBeenCalled();
  });

  it('sends the window to the tabs that hold history, and none to the tabs of open work', async () => {
    renderHunts('/hunts?range=24h');
    await waitFor(() => expect(getLeadCountsMock.mock.calls.length).toBe(2));
    const windowed = getLeadCountsMock.mock.calls.find(([q]) => q?.since)?.[0];
    expect(hoursBack(windowed.since)).toBeCloseTo(24, 1);
    expect(getLeadCountsMock).toHaveBeenCalledWith();
    for (const tab of ['closed', 'fleet_condition', 'all']) {
      await waitFor(() => expect(screen.getByTestId(`leads-tab-count-${tab}`).textContent).toBe('1'));
    }
    // The tabs of leads that wait count every age, and each says so on
    // screen (bulk plan, decision 45). The All tab counts the window.
    for (const tab of ['needs_decision', 'in_progress']) {
      expect(screen.getByTestId(`leads-tab-count-${tab}`).textContent).toBe('2');
      expect(screen.getByTestId(`leads-tab-anyage-${tab}`).textContent).toBe('· at any age');
    }
    // NEGATIVE CONTROL: a tab that reads the window states no "at any age".
    expect(screen.queryByTestId('leads-tab-anyage-all')).toBeNull();
    expect(screen.queryByTestId('leads-tab-anyage-closed')).toBeNull();
    expect(getLeadsMock).toHaveBeenCalledWith('needs_decision');
    await waitFor(() => expect(screen.getByTestId('leads-scope').textContent).toBe('at any age'));
  });

  it('states the window on a tab that holds history', async () => {
    renderHunts('/hunts?range=24h&leads=closed');
    await waitFor(() => expect(getLeadsMock).toHaveBeenCalled());
    expect(hoursBack(getLeadsMock.mock.calls[0][1].since)).toBeCloseTo(24, 1);
    await waitFor(() => expect(screen.getByTestId('leads-scope').textContent).toBe('last 24 hours'));
  });

  it('keeps every lead of a host when a host page link names one', async () => {
    // NEGATIVE CONTROL. The host link promises all the leads of the host.
    renderHunts('/hunts?range=24h&lead_entity=192.0.2.10&leads=all');
    await waitFor(() => expect(getLeadsMock).toHaveBeenCalled());
    expect(getLeadsMock).toHaveBeenCalledWith('all', { entity: '192.0.2.10' });
    await waitFor(() => expect(screen.getByTestId('leads-scope').textContent).toBe('at any age'));
  });
});

// Bulk plan, decision 45: the window of the page lives in the address. A
// custom window was component state, and a reload lost it.
describe('a custom window of the Hunts page', () => {
  const FROM = '2026-11-01T00:00';
  const TO = '2026-11-08T12:00';
  const PATH = `/hunts?tab=hunts&range=custom&from=${FROM}&to=${TO}`;

  function LocationProbe() {
    const location = useLocation();
    return <div data-testid="loc">{location.pathname + location.search}</div>;
  }

  function renderAt(path: string) {
    return render(
      <MemoryRouter initialEntries={[path]}>
        <DemoProvider demo={false}>
          <ShellProvider>
            <Routes>
              <Route
                path="/hunts"
                element={
                  <>
                    <Hunts />
                    <LocationProbe />
                  </>
                }
              />
            </Routes>
          </ShellProvider>
        </DemoProvider>
      </MemoryRouter>,
    );
  }

  it('is still there after a reload: the address keeps it and each read sends it', async () => {
    const api = await import('../lib/api');
    const getHunts = vi.mocked(api.getHunts);
    getHunts.mockClear();
    const first = renderAt(PATH);
    await waitFor(() => expect(getHunts).toHaveBeenCalled());
    const sent = getHunts.mock.calls[0][0] as { since?: string; until?: string };
    // The custom fields read as wall time (lib/timeRange.ts wireBound).
    expect(sent.since).toBe(new Date(FROM).toISOString());
    expect(sent.until).toBe(new Date(TO).toISOString());
    // The page wrote nothing over the window in the address.
    const loc = new URLSearchParams(screen.getByTestId('loc').textContent!.split('?')[1]);
    expect([loc.get('range'), loc.get('from'), loc.get('to')]).toEqual(['custom', FROM, TO]);
    first.unmount();

    // The reload: the same address opens the same window.
    getHunts.mockClear();
    renderAt(PATH);
    await waitFor(() => expect(getHunts).toHaveBeenCalled());
    expect(getHunts.mock.calls[0][0]).toMatchObject({
      since: new Date(FROM).toISOString(),
      until: new Date(TO).toISOString(),
    });
    // NEGATIVE CONTROL: the default window sends a span of 7 days and no end.
    getHunts.mockClear();
    renderAt('/hunts?tab=hunts');
    await waitFor(() => expect(getHunts).toHaveBeenCalled());
    const plain = getHunts.mock.lastCall![0] as { since?: string; until?: string };
    expect(hoursBack(plain.since!)).toBeCloseTo(24 * 7, 0);
    expect(plain.until).toBeUndefined();
  });
});

// Review of lane D, finding 3: the Hunts page kept the presets of the
// filter, "as now" (bulk plan, decision 45). The hook offered 24h, 7d and
// 30d only, and a link or a saved view with range=3d read 7 days.
describe('the presets of the Hunts page', () => {
  const PRESETS = ['15m', '1h', '4h', '24h', '3d', '7d', '30d'];

  it('keeps each preset of the filter, and a link with range=3d reads 3 days', async () => {
    const api = await import('../lib/api');
    const getHunts = vi.mocked(api.getHunts);
    getHunts.mockClear();
    renderHunts('/hunts?tab=hunts&range=3d');
    await waitFor(() => expect(getHunts).toHaveBeenCalled());
    const sent = getHunts.mock.lastCall![0] as { since?: string };
    expect(hoursBack(sent.since!)).toBeCloseTo(72, 0);
    const segments = within(await screen.findByTestId('time-segments'));
    for (const preset of PRESETS) expect(segments.getByRole('button', { name: preset })).toBeTruthy();
    expect(segments.getByRole('button', { name: '3d' })).toHaveAttribute('aria-pressed', 'true');
  });

  it('applies a saved view with range=3d as 3 days', async () => {
    listSavedViewsMock.mockResolvedValue([
      { id: 4, screen: 'hunts', name: 'Three days', query: { range: '3d' }, created_at: null },
    ]);
    const api = await import('../lib/api');
    const getHunts = vi.mocked(api.getHunts);
    renderHunts('/hunts?tab=hunts');
    const chip = await screen.findByTitle('Apply the saved view "Three days"');
    getHunts.mockClear();
    fireEvent.click(chip);
    await waitFor(() => expect(getHunts).toHaveBeenCalled());
    const sent = getHunts.mock.lastCall![0] as { since?: string };
    expect(hoursBack(sent.since!)).toBeCloseTo(72, 0);
    listSavedViewsMock.mockResolvedValue([]);
  });
});
