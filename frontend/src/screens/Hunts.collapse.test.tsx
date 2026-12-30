// The four sections of the Hunts tab fold.
//
// The page is long: hits, leads, hunts, schedules. An analyst who works the
// leads should not scroll past fifty hit cards to reach them. A chevron folds a
// section, and the fold stays on this browser.
//
// A folded section still says what it is and how many it holds: the title, the
// count and the definition line stay. And a Needs-you link still lands on the
// work, so it unfolds the block it jumps to before it scrolls there.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DemoProvider } from '../lib/demo';

const HIT = vi.hoisted(() => ({
  id: 42,
  analytic_id: 'local-rare-service',
  analytic_title: 'A workstation reaches a service it has never reached',
  analytic_status: 'shadow',
  recorded_in_shadow: true,
  tier: 'local',
  entity_kind: 'host',
  entity_key: '10.1.10.21',
  born_at: new Date(Date.now() - 3_600_000).toISOString(),
  first_seen_at: new Date(Date.now() - 3_600_000).toISOString(),
  occurrences: 1,
  summary: null,
  state: 'hit',
  missing: [],
  receipts: {
    matched_ids: ['a1'],
    matched_fields: ['destination.port'],
    dry_run: { window_days: 30, fires: 1, entities: ['10.1.10.21'] },
    overlap: [],
    baseline: null,
    complete: true,
    missing: [],
  },
  read: false,
  lead_id: null,
  lead_status: null,
  document_count: 1,
}));

const LEAD = vi.hoisted(() => ({
  id: 7,
  status: 'open',
  formed_at: new Date(Date.now() - 5 * 3_600_000).toISOString(),
  updated_at: new Date(Date.now() - 5 * 3_600_000).toISOString(),
  entities: [['host', '10.1.10.21']],
  kinds: ['novel_destination', 'off_hours'],
  weight_at_formation: 1.07,
  scope_count: 1,
  hunt_id: null,
  shadow: false,
  single_signal: false,
  observations: [],
}));

const SCHEDULE = vi.hoisted(() => ({
  id: 1,
  objective: 'Nightly beacon sweep',
  intervalMinutes: 1440,
  enabled: true,
  lastRunAt: null,
  createdBy: 'analyst',
  createdAt: '2026-09-01T00:00:00+00:00',
}));

const needsYouMock = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunts: vi.fn().mockResolvedValue([]),
  getHuntStats: vi.fn().mockResolvedValue([]),
  getHuntTemplates: vi.fn().mockResolvedValue([]),
  getHuntSchedules: vi
    .fn()
    .mockResolvedValue({ schedules: [SCHEDULE], masterSwitchEnabled: true }),
  listSavedViews: vi.fn().mockResolvedValue([]),
  getAnalytics: vi.fn().mockResolvedValue({ analytics: [], counts: {} }),
  getAnalytic: vi.fn(),
  getAnalyticHits: vi
    .fn()
    .mockResolvedValue({ hits: [HIT], counts: { all: 1, unread: 1, live: 0, shadow: 1 } }),
  getNeedsYou: needsYouMock,
  getLeads: vi.fn().mockResolvedValue([LEAD]),
  getHuntCatalog: vi.fn().mockResolvedValue({
    specs: [],
    sweeps_enabled: true,
    sweep_interval_minutes: 60,
    sweep_window_minutes: 61,
    last_sweep_at: null,
  }),
}));

import { ShellProvider } from '../shell/ShellContext';
import { COLLAPSE_SECTION, EXPAND_SECTION } from '../lib/tooltips';
import { Hunts } from './Hunts';

function renderHunts(path = '/hunts?tab=hunts') {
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

/** The button of a fold: its name is the heading, and aria-expanded is its state. */
const chevron = (name: string, expanded: boolean) => screen.getByRole('button', { name, expanded });

beforeEach(() => {
  localStorage.clear();
  needsYouMock
    .mockReset()
    .mockResolvedValue({ unread_shadow_hits: 1, leads_needing_decision: 1, total: 2 });
});

afterEach(() => localStorage.clear());

describe('folding a section of the Hunt Console', () => {
  it('folds the hits and keeps the title, the count and the definition', async () => {
    renderHunts('/hunts?tab=analytics');
    await screen.findByTestId(`analytic-hit-${HIT.id}`);

    fireEvent.click(chevron('Analytic hits', true));

    await waitFor(() => expect(screen.queryByTestId(`analytic-hit-${HIT.id}`)).toBeNull());
    const block = document.getElementById('analytic-hits')!;
    expect(block.textContent).toContain('Analytic hits');
    expect(block.textContent).toContain('1 unread');
    expect(within(block).getByTestId('define-hit')).toBeTruthy();
    // The filters describe a list nobody can see.
    expect(within(block).queryByRole('button', { name: /^Unread/ })).toBeNull();
  });

  // The leads are a tab now, and a tab has no fold. A fold that this browser
  // stored for the old block does not hide the leads.
  it('shows the leads whole on their tab, with no fold', async () => {
    localStorage.setItem('soc-ai.hunts.collapsed.leads', '1');
    renderHunts('/hunts');
    expect(await screen.findByTestId(`lead-${LEAD.id}`)).toBeTruthy();
    const strip = screen.getByTestId('leads-strip');
    expect(within(strip).getByTestId('define-lead')).toBeTruthy();
    expect(screen.queryByRole('button', { name: /^(Collapse |Expand )?Leads$/ })).toBeNull();
  });

  // The tab names the hunts and counts them, so the table has no head and no
  // fold of its own (review 2026-12-06, N7). A fold that this browser stored
  // for the old section does not hide the hunts.
  it('shows the hunts whole on their tab, with no fold', async () => {
    localStorage.setItem('soc-ai.hunts.collapsed.hunts', '1');
    renderHunts();
    expect(await screen.findByText('Objective')).toBeTruthy();
    expect(screen.queryByRole('button', { name: /^(Collapse |Expand )?Hunts$/ })).toBeNull();
    expect(screen.getByTestId('define-hunt')).toBeTruthy();
    expect(screen.getByRole('button', { name: /New hunt/ })).toBeTruthy();
    // NEGATIVE CONTROL: the scheduled hunts keep their fold.
    expect(chevron('Scheduled hunts', true)).toBeTruthy();
  });

  it('folds the scheduled hunts', async () => {
    renderHunts();
    await screen.findByText(SCHEDULE.objective);

    fireEvent.click(chevron('Scheduled hunts', true));

    await waitFor(() => expect(screen.queryByText(SCHEDULE.objective)).toBeNull());
    expect(screen.getByTestId('define-schedule')).toBeTruthy();
    expect(screen.queryByPlaceholderText('New recurring hunt objective')).toBeNull();
  });

  it('writes the fold to this browser and reads it on the next visit', async () => {
    const first = renderHunts('/hunts?tab=analytics');
    await screen.findByTestId(`analytic-hit-${HIT.id}`);
    fireEvent.click(chevron('Analytic hits', true));
    await waitFor(() =>
      expect(localStorage.getItem('soc-ai.hunts.collapsed.hits')).toBe('1'),
    );

    first.unmount();
    renderHunts('/hunts?tab=analytics');
    await screen.findByTestId('define-hit');
    expect(screen.queryByTestId(`analytic-hit-${HIT.id}`)).toBeNull();
    expect(chevron('Analytic hits', false)).toBeTruthy();
  });

  it('states on the chevron what a fold does and where it is kept', async () => {
    renderHunts('/hunts?tab=analytics');
    await screen.findByTestId(`analytic-hit-${HIT.id}`);
    const button = chevron('Analytic hits', true);
    expect(button.getAttribute('title')).toBe(COLLAPSE_SECTION);
    expect(button.getAttribute('aria-expanded')).toBe('true');
    const controls = button.getAttribute('aria-controls')!;
    expect(document.getElementById(controls)).toBeTruthy();

    fireEvent.click(button);
    await waitFor(() =>
      expect(chevron('Analytic hits', false).getAttribute('aria-expanded')).toBe('false'),
    );
    expect(chevron('Analytic hits', false).getAttribute('title')).toBe(EXPAND_SECTION);
  });

  // The Needs you page, the sidebar badge and the bell link to the unread
  // hits. The link opens the Analytics tab and unfolds the block.
  it('unfolds the block a Needs-you link jumps to', async () => {
    localStorage.setItem('soc-ai.hunts.collapsed.hits', '1');
    renderHunts('/hunts?tab=analytics&hits=unread#analytic-hits');
    expect(await screen.findByTestId(`analytic-hit-${HIT.id}`)).toBeTruthy();
  });

  // An older link names no tab. The hit anchor opens the Analytics tab.
  it('opens the Analytics tab for a hit anchor with no tab in the address', async () => {
    renderHunts('/hunts?hits=unread#analytic-hits');
    expect(await screen.findByTestId(`analytic-hit-${HIT.id}`)).toBeTruthy();
    expect(screen.getByTestId('hunts-tab-analytics').getAttribute('aria-selected')).toBe('true');
  });

  // The address keeps the fragment after the jump. The effect that opens a
  // block must not re-open the section the analyst folds under it.
  it('still folds a section the address names', async () => {
    renderHunts('/hunts#analytic-hits');
    await screen.findByTestId(`analytic-hit-${HIT.id}`);

    fireEvent.click(chevron('Analytic hits', true));

    await waitFor(() => expect(screen.queryByTestId(`analytic-hit-${HIT.id}`)).toBeNull());
    expect(chevron('Analytic hits', false)).toBeTruthy();
  });

  it('opens the leads for the link of the Needs you page', async () => {
    renderHunts('/hunts?leads=needs_decision#leads');
    expect(await screen.findByTestId(`lead-${LEAD.id}`)).toBeTruthy();
    expect(screen.getByTestId('hunts-tab-leads').getAttribute('aria-selected')).toBe('true');
  });

  it('folds the hits alone on the Analytics tab: the table of the analytics has no fold', async () => {
    renderHunts('/hunts?tab=analytics');
    await screen.findByTestId('define-analytic');
    const folds = screen.getAllByRole('button').filter((b) => b.title === COLLAPSE_SECTION || b.title === EXPAND_SECTION);
    expect(folds).toEqual([chevron('Analytic hits', true)]);
  });
});
