// The Archived view of the leads (lane D2). The Hunts list has an Archived
// view. The leads had none, so an archived lead had no way back after the
// Undo toast closed. The chip reads GET /leads?archived=only in the window of
// the page, the address keeps it, and the bulk bar offers Restore only.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getLeads: vi.fn(),
  getLeadCounts: vi.fn(),
  getNeedsYou: vi.fn(),
}));
vi.mock('../lib/bulkApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/bulkApi')>()),
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
}));

import { getLeadCounts, getLeads, getNeedsYou, type Lead } from '../lib/api';
import { previewBulk, type BulkPreview } from '../lib/bulkApi';
import { pageWindow } from '../lib/timeRange';
import { leadCountsOf } from '../test/leadCounts';
import { LEADS_ARCHIVED_NOTE, LeadsStrip, archivedEmptyText, archivedNoteText, archivedTitleText } from './LeadsStrip';

const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const lead = (id: number, over: Partial<Lead> = {}): Lead => ({
  id,
  status: 'dismissed',
  formed_at: iso(2 * HOUR),
  updated_at: `2026-12-14T08:00:${String(id).padStart(2, '0')}Z`,
  entities: [['host', `192.0.2.${id}`]],
  kinds: ['novel_destination', 'off_hours'],
  weight_at_formation: 0.9,
  scope_count: 1,
  hunt_id: null,
  shadow: false,
  single_signal: false,
  observations: [],
  hunt_queued: false,
  ...over,
});

const LIVE = [lead(1, { status: 'open' })];
const ARCHIVED = [lead(7), lead(8)];

let lastPath = '';
function Where() {
  const loc = useLocation();
  lastPath = `${loc.pathname}${loc.search}`;
  return null;
}

const mount = (path = '/hunts', windowed = true) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route
          path="/hunts"
          element={
            <>
              <LeadsStrip paramBound window={windowed ? pageWindow('7d', null) : undefined} />
              <Where />
            </>
          }
        />
      </Routes>
    </MemoryRouter>,
  );

function restorePreview(n: number): BulkPreview {
  return {
    proposal_id: 1,
    token: 'tok',
    expires_at: '2026-12-15T10:15:00Z',
    count: n,
    total: n,
    cap: 2000,
    by_type: { lead: n },
    digest: 'd',
    sample: [],
    plans: [
      { verb: 'restore', applies: n, alerts: null, alerts_known: true, writes_so: false, can_undo: true, skips: [], options: {} },
    ],
  };
}

beforeEach(() => {
  vi.mocked(getNeedsYou).mockReset().mockRejectedValue(new Error('offline'));
  vi.mocked(getLeads)
    .mockReset()
    .mockImplementation(async (_status, _q, opts) => (opts?.archived === 'only' ? ARCHIVED : LIVE));
  vi.mocked(getLeadCounts)
    .mockReset()
    .mockImplementation(async (_q, opts) => leadCountsOf(() => (opts?.archived === 'only' ? ARCHIVED.length : LIVE.length)));
  vi.mocked(previewBulk)
    .mockReset()
    .mockImplementation(async (req) => restorePreview(req.ids?.length ?? 0));
});

describe('LeadsStrip: the Archived view', () => {
  it('reads the archived leads of the window, and the address keeps the view', async () => {
    mount();
    await screen.findAllByText(/192\.0\.2\.1\b/);
    fireEvent.click(screen.getByTestId('leads-archived-chip'));
    await waitFor(() => expect(lastPath).toBe('/hunts?leads_archived=only'));
    await screen.findAllByText(/192\.0\.2\.7/);
    const archivedCall = vi.mocked(getLeads).mock.calls.find((c) => c[2]?.archived === 'only');
    expect(archivedCall?.[0]).toBe('all');
    // The view reads the window of the page.
    const since = archivedCall?.[1]?.since;
    expect(since).toBeTruthy();
    expect((Date.now() - new Date(since as string).getTime()) / (24 * HOUR)).toBeGreaterThan(6.9);
    expect(screen.getByTestId('leads-heading').textContent).toMatch(/2 archived leads · last 7 days/);
    expect(screen.getByTestId('leads-archived-note').textContent).toBe(LEADS_ARCHIVED_NOTE);
    // The tabs of the live leads go away in the view.
    expect(screen.queryByTestId('leads-tab-anyage-needs_decision')).toBeNull();
  });

  it('opens on the view from the address, after a reload', async () => {
    mount('/hunts?leads_archived=only');
    await screen.findAllByText(/192\.0\.2\.8/);
    expect(screen.getByTestId('leads-archived-chip').getAttribute('aria-pressed')).toBe('true');
  });

  it('offers Restore only, with the count of the server', async () => {
    mount('/hunts?leads_archived=only');
    await screen.findAllByText(/192\.0\.2\.7/);
    fireEvent.click(screen.getByRole('checkbox', { name: /Select the 2 leads/ }));
    const bar = await screen.findByTestId('leads-bulk-bar');
    await waitFor(() => expect(within(bar).getByTestId('bulk-restore')).toBeTruthy());
    expect(within(bar).queryByTestId('bulk-archive')).toBeNull();
    expect(within(bar).queryByTestId('bulk-dismiss')).toBeNull();
    expect(within(bar).queryByRole('button', { name: /^Hunt/ })).toBeNull();
    await waitFor(() => expect(previewBulk).toHaveBeenCalled());
    const calls = vi.mocked(previewBulk).mock.calls;
    const req = calls[calls.length - 1]?.[0];
    expect(req?.scope).toBe('leads');
    expect(req?.ids?.map((t) => t.id).sort()).toEqual(['7', '8']);
  });

  it('states an empty view in the window of the page', () => {
    expect(archivedEmptyText('last 7 days')).toBe('No archived lead has an observation in the last 7 days.');
    expect(archivedEmptyText(null)).toBe('No lead is archived.');
  });

  it('turns the view off with a second press', async () => {
    mount('/hunts?leads_archived=only');
    await screen.findAllByText(/192\.0\.2\.7/);
    fireEvent.click(screen.getByTestId('leads-archived-chip'));
    await waitFor(() => expect(lastPath).toBe('/hunts'));
    await screen.findAllByText(/192\.0\.2\.1\b/);
  });
});

// Review of lane H 2026-12-15: with a host filter the view reads every age,
// and the note and the hover of the chip said "the archived leads of this
// window". The heading of the same view said "at any age".
describe('LeadsStrip: the Archived view under a host filter', () => {
  it('states every age in the note and the hover when a host filter is on', async () => {
    mount('/hunts?leads_archived=only&lead_entity=192.0.2.7');
    await screen.findAllByText(/192\.0\.2\.7/);
    const archivedCall = vi.mocked(getLeads).mock.calls.find((c) => c[2]?.archived === 'only');
    expect(archivedCall?.[1]?.since).toBeUndefined();
    // The heading takes its scope with the answer of the read: wait for it.
    await waitFor(() => expect(screen.getByTestId('leads-heading').textContent).toMatch(/at any age/));
    const note = screen.getByTestId('leads-archived-note').textContent ?? '';
    expect(note).toBe('The list shows the archived leads of this host at any age. Restore puts a lead back on the list.');
    expect(note).not.toMatch(/window/);
    const hover = screen.getByTestId('leads-archived-chip').getAttribute('title') ?? '';
    expect(hover).toMatch(/of this host at any age/);
    expect(hover).not.toMatch(/window/);
  });

  it('keeps the words of the window with no host filter', () => {
    // NEGATIVE CONTROL: the view of the page window names the window.
    expect(archivedNoteText('last 7 days', false)).toBe(LEADS_ARCHIVED_NOTE);
    expect(archivedTitleText('last 7 days', false)).toMatch(/of this window/);
    expect(archivedNoteText(null, false)).toBe(
      'The list shows the archived leads at any age. Restore puts a lead back on the list.',
    );
    expect(archivedEmptyText(null, true)).toBe('No lead of this host is archived.');
  });
});
