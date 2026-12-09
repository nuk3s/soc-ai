// Hunts page: the counts of a failed read.
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { DemoProvider } from '../lib/demo';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunts: vi.fn(),
  getHuntTotals: vi.fn(),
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

import { getHunts, getHuntTotals } from '../lib/api';

/** The pressed "All" chip of the Type presets. */
const typeAll = (): HTMLElement =>
  screen
    .getAllByRole('button')
    .find((b) => b.getAttribute('aria-pressed') === 'true' && /^All\s*\d*$/.test(b.textContent?.trim() ?? ''))!;

// Review 2026-12-06, shell-x4 and hunt-x15: a failed first read of the hunt
// list stated "0 hunts in the last 7 days" in the header and "Hunts 0" in
// the tab, and the tab read 0 before the read ended.
describe('the counts of the Hunts page before and after a failed read', () => {
  beforeEach(() => {
    vi.mocked(getHunts).mockReset();
    vi.mocked(getHuntTotals).mockReset();
  });

  it('states no count when the first read fails', async () => {
    vi.mocked(getHunts).mockRejectedValue(new Error('HTTP 500'));
    vi.mocked(getHuntTotals).mockRejectedValue(new Error('HTTP 500'));
    renderHunts('/hunts?tab=hunts');
    expect(await screen.findByTestId('hunt-stats-unknown')).toHaveTextContent('soc-ai could not read the count.');
    expect(screen.getByTestId('hunt-stats-line').textContent).not.toMatch(/\b0 hunts?\b/);
    expect(screen.queryByTestId('hunts-tab-hunts-count')).toBeNull();
    expect(screen.getByRole('heading', { level: 1, name: 'Hunts' })).toBeTruthy();
    // The Type chip states no number that soc-ai did not read (hunt-y11).
    expect(typeAll().textContent?.trim()).toBe('All');
    // The failed read names its object (walk 5, hunt-objects-z7).
    expect(await screen.findByText('Could not load the hunts')).toBeTruthy();
    expect(screen.queryByText('Could not load this view')).toBeNull();
  });

  it('shows no tab count while the first read is in flight', async () => {
    vi.mocked(getHunts).mockReturnValue(new Promise(() => {}));
    vi.mocked(getHuntTotals).mockReturnValue(new Promise(() => {}));
    renderHunts('/hunts');
    await screen.findByTestId('hunts-panel-leads');
    expect(screen.queryByTestId('hunts-tab-hunts-count')).toBeNull();
    expect(screen.queryByTestId('hunt-stats-unknown')).toBeNull();
  });

  it('NEGATIVE CONTROL: a read that answers states its count', async () => {
    vi.mocked(getHunts).mockResolvedValue([]);
    vi.mocked(getHuntTotals).mockRejectedValue(new Error('HTTP 500'));
    renderHunts('/hunts?tab=hunts');
    await waitFor(() => expect(screen.getByTestId('hunts-tab-hunts-count')).toHaveTextContent('0'));
    expect(screen.queryByTestId('hunt-stats-unknown')).toBeNull();
    expect(typeAll().textContent?.replace(/\s+/g, '')).toBe('All0');    expect(screen.queryByText('Could not load the hunts')).toBeNull();
  });
});
