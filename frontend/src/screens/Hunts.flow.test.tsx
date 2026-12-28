// "How this flows" on the Hunts page.
//
// The page reads as the pipeline and never drew it. The link in the header and
// the link at the end of every definition line open one drawer with the chart.
// The address carries the drawer, the way `?new=1` carries the composer: a
// reload keeps it open, closing takes the parameter out, and a tab change
// clears it with the rest of the tab's filters.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { DemoProvider } from '../lib/demo';
import { DEFINE_CAMPAIGN, DEFINE_NEEDS_YOU } from '../lib/tooltips';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunts: vi.fn().mockResolvedValue([]),
  getHuntStats: vi.fn().mockResolvedValue([]),
  getHuntTemplates: vi.fn().mockResolvedValue([]),
  getHuntSchedules: vi.fn().mockResolvedValue({ schedules: [], masterSwitchEnabled: true }),
  listSavedViews: vi.fn().mockResolvedValue([]),
  getAnalytics: vi.fn().mockResolvedValue({ analytics: [], counts: {} }),
  getAnalytic: vi.fn(),
  getAnalyticHits: vi
    .fn()
    .mockResolvedValue({ hits: [], counts: { all: 0, unread: 0, live: 0, shadow: 0 } }),
  getNeedsYou: vi
    .fn()
    .mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0 }),
  getLeads: vi.fn().mockResolvedValue([]),
  getHuntCatalog: vi.fn().mockResolvedValue({
    specs: [],
    sweeps_enabled: true,
    sweep_interval_minutes: 60,
    sweep_window_minutes: 61,
    last_sweep_at: null,
  }),
}));

import { ShellProvider } from '../shell/ShellContext';
import { Hunts } from './Hunts';

/** The address bar, so a test can read what the link and the Close wrote. */
function LocationProbe() {
  const l = useLocation();
  return <div data-testid="loc">{l.pathname + l.search}</div>;
}

function renderHunts(path = '/hunts?tab=hunts') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <DemoProvider demo={false}>
        <ShellProvider>
          <Routes>
            <Route path="/hunts" element={<Hunts />} />
          </Routes>
          <LocationProbe />
        </ShellProvider>
      </DemoProvider>
    </MemoryRouter>,
  );
}

const chart = () => screen.queryByTestId('hunting-flow-chart');
const address = () => screen.getByTestId('loc').textContent;

describe('How this flows', () => {
  it('opens the chart from the address', async () => {
    renderHunts('/hunts?flow=1');
    expect(await screen.findByTestId('hunting-flow-chart')).toBeTruthy();
    // The chart ends in the campaign and Needs you, and the lines under it say so.
    const lines = screen.getByTestId('flow-definitions');
    expect(lines.textContent).toContain(DEFINE_CAMPAIGN);
    expect(lines.textContent).toContain(DEFINE_NEEDS_YOU);
  });

  it('keeps the drawer shut on the plain address', async () => {
    renderHunts();
    await screen.findByTestId('define-hunt');
    expect(chart()).toBeNull();
  });

  it('opens from the link in the Hunt Console header', async () => {
    renderHunts();
    const header = await screen.findByTestId('hunt-stats-line');
    fireEvent.click(within(header).getByRole('link', { name: 'How this flows' }));
    expect(await screen.findByTestId('hunting-flow-chart')).toBeTruthy();
    expect(address()).toBe('/hunts?tab=hunts&flow=1');
  });

  // Panel of 1.6.2, U4: no product word of the page led to the glossary.
  it('opens the glossary from the header', async () => {
    renderHunts('/hunts');
    fireEvent.click(await screen.findByRole('button', { name: 'What the words mean' }));
    expect(await screen.findByRole('dialog', { name: 'Glossary' })).toBeTruthy();
  });

  it('carries the link at the end of every definition line', async () => {
    // Each tab states what its things are, and each line carries the link.
    const tabs: [string, string[]][] = [
      ['/hunts', ['lead']],
      // The schedule line holds no link: the header holds it once on the
      // tab (review 2026-12-06, hunt-x7).
      ['/hunts?tab=hunts', ['hunt']],
      ['/hunts?tab=analytics', ['hit', 'analytic']],
    ];
    for (const [path, things] of tabs) {
      const view = renderHunts(path);
      for (const thing of things) {
        const line = await screen.findByTestId(`define-${thing}`);
        expect(within(line).getByRole('link', { name: 'How this flows' })).toBeTruthy();
      }
      view.unmount();
    }
  });

  it('NEGATIVE CONTROL: the schedule line carries no second link', async () => {
    renderHunts('/hunts?tab=hunts');
    const line = await screen.findByTestId('define-schedule');
    expect(within(line).queryByRole('link', { name: 'How this flows' })).toBeNull();
    // The definition of a hunt sits in a closed fold.
    expect((screen.getByTestId('hunts-what-is') as HTMLDetailsElement).open).toBe(false);
  });

  it('takes the parameter out when the drawer closes', async () => {
    renderHunts('/hunts?flow=1&hits=unread');
    await screen.findByTestId('hunting-flow-chart');
    fireEvent.click(screen.getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(chart()).toBeNull());
    // The filter the address already carried stays. Only the drawer leaves.
    // The address named no tab, so the page wrote the tab that it implied.
    expect(address()).toBe('/hunts?hits=unread&tab=analytics');
  });

  it('clears the parameter on a tab change', async () => {
    renderHunts('/hunts?flow=1');
    await screen.findByTestId('hunting-flow-chart');
    fireEvent.click(screen.getByRole('tab', { name: /^Analytics/ }));
    await waitFor(() => expect(chart()).toBeNull());
    expect(address()).toBe('/hunts?tab=analytics');
  });
});
