// The Dashboard's "N pipeline errors" KPI must be THE SAME QUERY its deep link
// opens (?verdict=pipeline_error over the 30d widening). It used to count
// fallbacks in the newest-100 unfiltered sample: once the Investigations list
// became a real server-side query, the list told the truth (19 fallbacks in 30d
// on production) while the tile still read 0 — a dashboard count and its
// click-through disagreeing, in the direction that teaches an operator to stop
// looking. The seeded shape below reproduces that: zero fallbacks in the recent
// sample, several in the older match set.
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { InvestigationList, InvestigationRow } from '../../lib/types';

const inv = (id: string, over: Partial<InvestigationRow> = {}): InvestigationRow => ({
  id,
  name: `Run ${id}`,
  kind: 'suricata',
  verdict: 'false_positive',
  conf: 0.9,
  host: '192.0.2.10',
  dst: '198.51.100.7',
  status: 'complete',
  when: '1h ago',
  ts: '2026-08-08T10:00:00+00:00',
  alertId: `ev-${id}`,
  isPrimary: true,
  fallback: false,
  ...over,
});

const envelope = (rows: InvestigationRow[], total = rows.length): InvestigationList => ({
  rows,
  total,
  running: 0,
  truePositives: 0,
  totalAll: 200,
  active: false,
  limit: rows.length || 50,
  offset: 0,
});

// The recent sample: completed FPs only — the saturated page that made the old
// tile read zero.
const RECENT = [inv('r1'), inv('r2'), inv('r3')];

// The deep link's match set, all older than the recent sample: two LIVE
// fallbacks, one the operator dismissed, one superseded by a later run. The
// tile counts the live two — dismiss and supersede semantics are the KPI's
// documented exclusions (livePipelineErrors) and must survive the move.
const FB = (id: string, over: Partial<InvestigationRow> = {}) =>
  inv(id, { verdict: 'needs_more_info', conf: 0.3, fallback: true, ts: '2026-07-20T10:00:00+00:00', ...over });
const FALLBACKS = [
  FB('fb1'),
  FB('fb2'),
  FB('fb3', { errorDismissed: true }),
  FB('fb4', { isPrimary: false }),
];

const listInvestigations = vi.hoisted(() => vi.fn());

vi.mock('../../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../lib/api')>()),
  getAlerts: vi.fn().mockResolvedValue({ groups: [], truncated: false, other_docs: 0 }),
  getDossierConflicts: vi.fn().mockResolvedValue({ pending: 0, rows: [] }),
  getQualityEvalStatus: vi.fn().mockResolvedValue({ running: false }),
  listInvestigations,
  getAutoTriageStatus: vi.fn().mockResolvedValue({ active: false, hunted: 0, total: 0 }),
  getDataSources: vi.fn().mockResolvedValue({ sources: [] }),
  getQualityTrend: vi.fn().mockResolvedValue({ points: [] }),
  getHealth: vi.fn().mockResolvedValue(null),
  // Setup-health card: unconditional on mount, so every Dashboard-rendering
  // test needs it named or the global fetch guard rejects loudly. Green here
  // (this file isn't about setup health), so the admin-only detail read is
  // never reached regardless of role.
  getMe: vi.fn().mockResolvedValue({ username: 'ana', role: 'analyst', status: '' }),
  getPreflight: vi.fn().mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-08-19T00:00:00+00:00' }),
  getPreflightDetail: vi.fn().mockResolvedValue({ rows: [], checked_at: '2026-08-19T00:00:00+00:00' }),
}));

import { OperatorPanels as Dashboard } from './OperatorPanels';

describe('Status failed-investigation count', () => {
  it('counts the deep-link query, not the recent sample', async () => {
    listInvestigations.mockImplementation(async (q: { verdict?: string[] } = {}) =>
      q.verdict?.length ? envelope(FALLBACKS) : envelope(RECENT),
    );
    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>,
    );
    // Live fallbacks = 2 (dismissed + superseded excluded) even though the
    // recent sample holds ZERO fallbacks — the old newest-100 tally read 0 here.
    expect(await screen.findByRole('link', { name: '2 failed investigations' })).toBeTruthy();

    // And the number is the DESTINATION's query: same verdict filter, same 30d
    // widening the deep-linked screen applies (Investigations.test pins the
    // screen's side of this handshake).
    const call = listInvestigations.mock.calls.find((c) => c[0]?.verdict?.length)?.[0];
    expect(call.verdict).toEqual(['pipeline_error']);
    const age = Date.now() - new Date(call.since).getTime();
    expect(age).toBeGreaterThan(29 * 86_400_000);
    expect(age).toBeLessThan(31 * 86_400_000);
  });

  // Owner rule: a surface with a different window states that window. The
  // count covers 30 days of investigations, a window and a unit of its own,
  // and the line says so. The Dashboard test of these words went with that
  // page (design refresh review, R27).
  it('states the window of the count beside the count', async () => {
    listInvestigations.mockImplementation(async (q: { verdict?: string[] } = {}) =>
      q.verdict?.length ? envelope(FALLBACKS) : envelope(RECENT),
    );
    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>,
    );
    const line = await screen.findByTestId('kpi-failed-investigations');
    await waitFor(() => expect(line.textContent).toBe('2 failed investigations · last 30 days'));
  });

  it('hides the tile when the deep-link query has no live fallbacks', async () => {
    listInvestigations.mockImplementation(async (q: { verdict?: string[] } = {}) =>
      q.verdict?.length
        ? envelope([FB('fb3', { errorDismissed: true })])
        : envelope(RECENT),
    );
    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>,
    );
    // The read of the failed list lands, and the panel draws no line.
    await waitFor(() => expect(vi.mocked(listInvestigations)).toHaveBeenCalled());
    await screen.findByText('Auto-Investigate');
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByText(/failed investigation/)).toBeNull();
  });

  // The KPI counts rows, because its two exclusions (dismissed, superseded)
  // are per-row facts SQL does not carry — so it can only ever count as far as
  // the page reaches. The server caps a page at 500, and a multi-hour gateway
  // outage against auto-triage produces fallbacks in the hundreds, so the cap
  // is reachable. Past it the tile must say it is a floor: an unmarked "500"
  // beside a list header reading "1–500 of 812" is the tile disagreeing with
  // its own click-through again, just quieter.
  it('marks the count as a floor when the match set overflows the page', async () => {
    const many = Array.from({ length: 500 }, (_, i) => FB(`fb${i}`));
    listInvestigations.mockImplementation(async (q: { verdict?: string[] } = {}) =>
      q.verdict?.length ? envelope(many, 812) : envelope(RECENT),
    );
    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>,
    );
    const link = await screen.findByRole('link', { name: '500+ failed investigations' });
    // And the "+" is explained where the operator can see it, not left to guess.
    expect(link.getAttribute('title')).toMatch(/at least/i);
  });

  it('leaves the count unmarked when the whole match set fits on the page', async () => {
    listInvestigations.mockImplementation(async (q: { verdict?: string[] } = {}) =>
      // total counts the dismissed and superseded rows the KPI excludes, so
      // total > live-count is NORMAL and must not be mistaken for truncation.
      q.verdict?.length ? envelope(FALLBACKS) : envelope(RECENT),
    );
    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>,
    );
    expect(await screen.findByRole('link', { name: '2 failed investigations' })).toBeTruthy();
    expect(screen.queryByRole('link', { name: /\+ failed investigation/ })).toBeNull();
  });

  // The tile's exclusions used to exist only in the browser, so the list it
  // opens could not reproduce its number: nine, eight, seven on the tile beside
  // a list of twenty (dogfood 2026-09-07, D2). Both surfaces now name the same
  // partition in the same query.
  it('names the partition it counts, so the deep link can reproduce it', async () => {
    listInvestigations.mockImplementation(async (q: { verdict?: string[] } = {}) =>
      q.verdict?.length ? envelope(FALLBACKS) : envelope(RECENT),
    );
    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>,
    );
    await screen.findByRole('link', { name: '2 failed investigations' });
    const call = listInvestigations.mock.calls.find((c) => c[0]?.verdict?.length)?.[0];
    expect(call.errorState).toBe('live');
  });

  it('marks the count as a floor when the SERVER says the set outgrew its cap', async () => {
    // `partial` is the server's own signal: the partition is decided in Python
    // over one capped read, so past the cap `total` stops being a count. The
    // page-length comparison cannot see this, because the partition fits.
    listInvestigations.mockImplementation(async (q: { verdict?: string[] } = {}) =>
      q.verdict?.length
        ? { ...envelope(FALLBACKS), partial: true }
        : envelope(RECENT),
    );
    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>,
    );
    expect(await screen.findByRole('link', { name: '2+ failed investigations' })).toBeTruthy();
  });
});

describe('Status failed-investigation count, runs that died without a verdict', () => {
  // A run that ended in 'error' with no verdict wrote no report, so it never
  // carried the E1.2 fallback marker and the tile that counted only `fallback`
  // saw none of them. 188 stood on a deployed instance for ten weeks.
  const DEAD = (id: string, over: Partial<InvestigationRow> = {}) =>
    inv(id, {
      verdict: 'untriaged',
      conf: null,
      status: 'error',
      fallback: false,
      noVerdict: true,
      ts: '2026-07-20T10:00:00+00:00',
      ...over,
    });

  it('counts a failed run alongside a fallback', async () => {
    listInvestigations.mockImplementation(async (q: { verdict?: string[] } = {}) =>
      q.verdict?.length ? envelope([FB('fb1'), DEAD('d1'), DEAD('d2')]) : envelope(RECENT),
    );
    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>,
    );
    expect(await screen.findByRole('link', { name: '3 failed investigations' })).toBeTruthy();
  });

  it('stops counting a failed run once it is dismissed', async () => {
    listInvestigations.mockImplementation(async (q: { verdict?: string[] } = {}) =>
      q.verdict?.length
        ? envelope([DEAD('d1', { errorDismissed: true }), DEAD('d2')])
        : envelope(RECENT),
    );
    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>,
    );
    expect(await screen.findByRole('link', { name: '1 failed investigation' })).toBeTruthy();
  });

  // Negative control: a healthy instance grows no tile. Cancelled and
  // interrupted runs reach no verdict either, and neither is a failure the
  // owner has to act on.
  it('shows nothing when every run either landed or was stopped on purpose', async () => {
    listInvestigations.mockImplementation(async (q: { verdict?: string[] } = {}) =>
      q.verdict?.length
        ? envelope([
            inv('c1', { status: 'cancelled', verdict: 'untriaged', conf: null }),
            inv('i1', { status: 'interrupted', verdict: 'untriaged', conf: null }),
          ])
        : envelope(RECENT),
    );
    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>,
    );
    // The read of the failed list lands, and the panel draws no line.
    await waitFor(() => expect(vi.mocked(listInvestigations)).toHaveBeenCalled());
    await screen.findByText('Auto-Investigate');
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByText(/failed investigation/)).toBeNull();
  });
});
