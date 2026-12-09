// An older link names no tab. The bell notices of the backend link to
// `/hunts?hits=unread` and `/hunts?kind=triggered`, and a bookmark may hold
// `/hunts?new=1` or `/hunts#analytic-hits`. huntsTabOf opens the tab that the
// parameter implies. The press that clears that parameter (the All chip of the
// hits, the All type chip, the close of the composer) left the address with
// no tab, and the page then showed the Leads tab: the list was gone.
//
// The page now writes the implied tab into the address. A press that clears a
// filter keeps the tab, and the plain address stays the Leads tab.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { DemoProvider } from '../lib/demo';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunts: vi.fn().mockResolvedValue([]),
  getHuntStats: vi.fn().mockResolvedValue([]),
  getHuntTemplates: vi.fn().mockResolvedValue([]),
  getHuntSchedules: vi.fn().mockResolvedValue({ schedules: [], masterSwitchEnabled: true }),
  listSavedViews: vi.fn().mockResolvedValue([]),
  getAnalytics: vi.fn().mockResolvedValue({ analytics: [], counts: {} }),
  getAnalytic: vi.fn(),
  getAnalyticHits: vi.fn().mockResolvedValue({
    hits: [],
    counts: { all: 0, unread: 0, live: 0, shadow: 0 },
  }),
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

function LocationProbe() {
  const l = useLocation();
  return <div data-testid="loc">{l.pathname + l.search + l.hash}</div>;
}

function renderHunts(path: string) {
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

const loc = () => screen.getByTestId('loc').textContent ?? '';
const params = () => new URLSearchParams(loc().split('?')[1]?.split('#')[0] ?? '');

/** The All chip of the hits block. */
function hitsChip(label: string) {
  const block = document.getElementById('analytic-hits')!;
  return within(block)
    .getAllByRole('button')
    .find((b) => b.textContent?.startsWith(label))!;
}

/** The All chip of the hunt types, outside the hits block and the leads strip. */
function typeChip(label: string) {
  const panel = screen.getByTestId('hunts-panel-hunts');
  return within(panel)
    .getAllByText(label)
    .find((c) => !c.closest('#analytic-hits') && !c.closest('[data-testid="leads-strip"]'))!
    .closest('button')!;
}

describe('Hunt Console older links keep their tab', () => {
  it('keeps the Analytics tab when the analyst clears the hit filter of a bell link', async () => {
    renderHunts('/hunts?hits=unread');
    await screen.findByTestId('hunts-panel-analytics');

    fireEvent.click(hitsChip('All'));
    await waitFor(() => expect(params().has('hits')).toBe(false));
    expect(screen.queryByTestId('hunts-panel-leads')).toBeNull();
    expect(screen.getByTestId('hunts-panel-analytics')).toBeTruthy();
    expect(document.getElementById('analytic-hits')).toBeTruthy();
    expect(params().get('tab')).toBe('analytics');
  });

  it('keeps the Hunts tab when the analyst clears the type of a sweep link', async () => {
    renderHunts('/hunts?kind=triggered');
    await screen.findByTestId('hunts-panel-hunts');

    fireEvent.click(typeChip('All'));
    await waitFor(() => expect(params().has('kind')).toBe(false));
    expect(screen.queryByTestId('hunts-panel-leads')).toBeNull();
    expect(screen.getByTestId('hunts-panel-hunts')).toBeTruthy();
    expect(params().get('tab')).toBe('hunts');
  });

  it('keeps the Hunts tab when the analyst closes the composer of an older link', async () => {
    renderHunts('/hunts?new=1');
    expect(await screen.findByRole('dialog')).toBeTruthy();
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(params().has('new')).toBe(false);
    expect(screen.queryByTestId('hunts-panel-leads')).toBeNull();
    expect(screen.getByTestId('hunts-panel-hunts')).toBeTruthy();
    expect(params().get('tab')).toBe('hunts');
  });

  // Review 2026-12-06, shell-x1: the composer rendered inside the Hunts tab
  // only, so New hunt wrote `new=1` on Analytics and Leads and opened nothing.
  it('opens the composer on the Analytics tab and keeps the tab', async () => {
    renderHunts('/hunts?tab=analytics');
    await screen.findByTestId('hunts-panel-analytics');
    expect(screen.queryByRole('dialog')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'New hunt' }));
    expect(await screen.findByRole('dialog')).toBeTruthy();
    expect(screen.getByTestId('hunts-panel-analytics')).toBeTruthy();
    expect(params().get('tab')).toBe('analytics');
  });

  it('opens the composer on the Leads tab and stays on Leads after the close', async () => {
    renderHunts('/hunts');
    await screen.findByTestId('hunts-panel-leads');
    fireEvent.click(screen.getByRole('button', { name: 'New hunt' }));
    expect(await screen.findByRole('dialog')).toBeTruthy();
    expect(params().get('tab')).toBe('leads');
    expect(screen.getByTestId('hunts-panel-leads')).toBeTruthy();
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Close' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    // The plain address is the Leads tab again.
    expect(params().has('tab')).toBe(false);
    expect(params().has('new')).toBe(false);
    expect(screen.getByTestId('hunts-panel-leads')).toBeTruthy();
  });

  it('keeps the Analytics tab of a hit anchor after a press that drops the anchor', async () => {
    renderHunts('/hunts#analytic-hits');
    await screen.findByTestId('hunts-panel-analytics');

    // A chip press writes the address with no fragment.
    fireEvent.click(hitsChip('Unread'));
    await waitFor(() => expect(params().get('hits')).toBe('unread'));
    fireEvent.click(hitsChip('All'));
    await waitFor(() => expect(params().has('hits')).toBe(false));
    expect(screen.queryByTestId('hunts-panel-leads')).toBeNull();
    expect(screen.getByTestId('hunts-panel-analytics')).toBeTruthy();
  });

  it('keeps the anchor of an older link while it writes the tab', async () => {
    renderHunts('/hunts#analytic-hits');
    await screen.findByTestId('hunts-panel-analytics');
    await waitFor(() => expect(loc()).toBe('/hunts?tab=analytics#analytic-hits'));
  });

  // Negative controls: the plain address is the Leads tab and gets no `tab`,
  // a named tab wins over a parameter of another tab, and the bell anchor
  // still sets the unread filter.
  it('writes no tab into the address of the Leads tab', async () => {
    for (const path of ['/hunts', '/hunts?range=30d', '/hunts?leads=needs_decision#leads']) {
      const view = renderHunts(path);
      await screen.findByTestId('hunts-panel-leads');
      await screen.findByTestId('leads-strip');
      expect(loc()).toBe(path);
      view.unmount();
    }
  });

  it('leaves a named tab alone', async () => {
    renderHunts('/hunts?tab=hunts&hits=unread');
    await screen.findByTestId('hunts-panel-hunts');
    expect(loc()).toBe('/hunts?tab=hunts&hits=unread');
  });

  it('keeps the unread filter that the bell anchor sets', async () => {
    renderHunts('/hunts#shadow-hits');
    await screen.findByTestId('hunts-panel-analytics');
    await waitFor(() => expect(params().get('tab')).toBe('analytics'));
    expect(params().get('hits')).toBe('unread');
  });
});
