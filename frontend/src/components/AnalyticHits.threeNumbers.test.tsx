// One analytic shows one count for one question (lab round 2026-11-22, WI2).
// One analytic read "97 hits · 56 unread · 42 machines", "15 observations ·
// 3 leads", "15 shadow hits · 56 unread at any age" and "83 hits" on one day.
// Every surface now prints three numbers with their window: new in the
// window, seen again in the window, and unread at any age.
import { render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAnalyticHits: vi.fn(),
  getHuntCatalog: vi.fn(),
}));

import { getAnalyticHits, getHuntCatalog, type AnalyticHit } from '../lib/api';
import { hitsInWindowWords, unreadAnyAgeWords, windowedHitWords } from '../lib/hitCounts';
import { ShellProvider } from '../shell/ShellContext';
import { AnalyticHits, hitsWindowLabel } from './AnalyticHits';

const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const SEEN_AGAIN: AnalyticHit = {
  id: 51,
  analytic_id: 'local-svc-ticket-from-workstation',
  analytic_title: 'A Kerberos ticket request names a service account',
  analytic_status: 'shadow',
  recorded_in_shadow: true,
  tier: 'local',
  entity_kind: 'host',
  entity_key: '192.0.2.30',
  born_at: iso(2 * HOUR),
  first_seen_at: iso(20 * 24 * HOUR),
  occurrences: 19,
  summary: null,
  state: 'hit',
  missing: [],
  receipts: null,
  read: false,
  lead_id: null,
  lead_status: null,
  document_count: 2,
};

const GROUP = {
  analytic_id: SEEN_AGAIN.analytic_id,
  analytic_title: SEEN_AGAIN.analytic_title,
  analytic_status: 'shadow',
  tier: 'local',
  analytic_exists: true,
  hits: 97,
  unread: 56,
  machines: 42,
  accounts: 0,
  newest_at: SEEN_AGAIN.born_at,
  new: 15,
  seen_again: 82,
};

const WINDOW = {
  days: 7,
  in_window: 97,
  older_unread: 0,
  since: iso(7 * 24 * HOUR),
  until: null,
  unit: 'hit',
  new: 15,
  seen_again: 82,
  unread_any_age: 56,
};

const mount = () =>
  render(
    <MemoryRouter initialEntries={['/hunts']}>
      <ShellProvider>
        <Routes>
          <Route path="/hunts" element={<AnalyticHits />} />
        </Routes>
      </ShellProvider>
    </MemoryRouter>,
  );

beforeEach(() => {
  vi.mocked(getAnalyticHits)
    .mockReset()
    .mockResolvedValue({
      hits: [SEEN_AGAIN],
      counts: { all: 97, unread: 56, live: 0, shadow: 97 },
      window: WINDOW,
      groups: [GROUP],
    });
  vi.mocked(getHuntCatalog).mockReset().mockResolvedValue({
    specs: [],
    sweeps_enabled: true,
    sweep_interval_minutes: 60,
    sweep_window_minutes: 61,
    last_sweep_at: new Date().toISOString(),
  } as never);
});

describe('the three numbers of the hits block', () => {
  it('states the window, then new, seen again and unread at any age', async () => {
    mount();
    // The label stands before the read ends, with a dash for the counts. Wait
    // for the counts: a read of the first render fails under a loaded
    // scheduler.
    await waitFor(() =>
      expect(screen.getByTestId('analytic-hits-window').textContent).toBe(
        'last 7 days: 15 new · 82 seen again · 56 unread at any age',
      ),
    );
  });

  it('states the same three numbers on the header of the analytic', async () => {
    mount();
    const counts = await screen.findByTestId('analytic-group-counts');
    expect(counts.textContent).toBe(
      'last 7 days: 15 new · 82 seen again · 56 unread at any age · 42 machines',
    );
    // The old line put 56 unread beside 97 hits with no window on either.
    expect(counts.textContent).not.toContain('97 hits');
  });

  it('states the last sighting on the card, then the first one', async () => {
    mount();
    const time = await screen.findByTestId('analytic-hit-time');
    expect(time.textContent).toBe('last seen 2h ago · first seen 20d ago');
    expect(within(await screen.findByTestId('analytic-hit-51')).getByText('seen 19 times')).toBeTruthy();
  });

  it('keeps the two counts of an older server', () => {
    // NEGATIVE CONTROL. A window with no new count keeps the words it had.
    expect(hitsWindowLabel(249, { days: 7, in_window: 39, older_unread: 210 }, 'last 7 days', 233)).toBe(
      '39 in the last 7 days · 210 older unread',
    );
  });
});

describe('the words of the three numbers', () => {
  it('writes each number once, with its window', () => {
    expect(windowedHitWords('last 24 hours', { new: 2, seen_again: 10 })).toBe(
      'last 24 hours: 2 new · 10 seen again',
    );
    expect(unreadAnyAgeWords(1234)).toBe('1,234 unread at any age');
    expect(hitsInWindowWords('last 7 days', { new: 1, seen_again: 0 })).toBe(
      '1 hit in the last 7 days: 1 new, 0 seen again',
    );
  });
});
