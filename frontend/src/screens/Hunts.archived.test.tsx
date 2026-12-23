// Review of lane D, finding 10: the console had no path to an archived hunt
// after the Undo toast closed. The hunt list has an Archived view now: the
// chip reads GET /hunts?archived=only, the address keeps it, and the bulk
// bar of the view offers Restore.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { DemoProvider } from '../lib/demo';
import type { HuntRow } from '../lib/types';

const row = (id: string, objective: string): HuntRow => ({
  id,
  objective,
  kind: 'chat',
  status: 'complete',
  findingCount: 0,
  threatFindingCount: 0,
  affectedHosts: 0,
  confidence: null,
  startedBy: 'alice',
  when: '1h',
  ts: new Date(Date.now() - 3_600_000).toISOString(),
});

const LIVE = row('h-live', 'Beacons on the mail relay');
const ARCHIVED = row('h-old', 'Old scans of the lab');

const getHuntsMock = vi.hoisted(() => vi.fn());
const previewBulkMock = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunts: getHuntsMock,
  getHuntTotals: vi.fn().mockResolvedValue({ hunts: 1, findings: 0, threat_findings: 0, running: 0, by_kind: {} }),
  getHuntStats: vi.fn().mockResolvedValue([]),
  getHuntTemplates: vi.fn().mockResolvedValue([]),
  getHuntSchedules: vi.fn().mockResolvedValue({ schedules: [], masterSwitchEnabled: true }),
  listSavedViews: vi.fn().mockResolvedValue([]),
  getShadowHits: vi.fn().mockResolvedValue({ hits: [], unread: 0 }),
  getAnalytics: vi.fn().mockResolvedValue({ analytics: [], counts: {} }),
  getAnalyticHits: vi.fn().mockResolvedValue({ hits: [], counts: { all: 0, unread: 0, live: 0, shadow: 0 } }),
  getNeedsYou: vi.fn().mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0 }),
  getNeedsYouCount: vi.fn().mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0 }),
  getLeads: vi.fn().mockResolvedValue([]),
  getLeadCounts: vi.fn().mockResolvedValue({ entity: null, counts: {} }),
}));
vi.mock('../lib/bulkApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/bulkApi')>()),
  previewBulk: previewBulkMock,
}));

import { ShellProvider } from '../shell/ShellContext';
import { HUNTS_ARCHIVED_NOTE, Hunts } from './Hunts';

/** The text of the hunt rows on screen. */
const rowsText = () => screen.queryAllByTestId('hunt-row').map((r) => r.textContent ?? '').join(' | ');
const shows = (objective: string) => waitFor(() => expect(rowsText()).toContain(objective));

function LocationProbe() {
  const location = useLocation();
  return <div data-testid="loc">{location.search}</div>;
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

const plan = (verb: string) => ({
  verb,
  applies: 1,
  alerts: null,
  alerts_known: true,
  writes_so: false,
  can_undo: true,
  skips: [],
  options: {},
});

beforeEach(() => {
  getHuntsMock.mockReset().mockImplementation(async (_q: unknown, opts?: { archived?: string }) =>
    opts?.archived === 'only' ? [ARCHIVED] : [LIVE],
  );
  previewBulkMock.mockReset().mockImplementation(async () => ({
    proposal_id: 1,
    token: 'tok',
    expires_at: new Date(Date.now() + 900_000).toISOString(),
    count: 1,
    total: 1,
    cap: 2000,
    by_type: { hunt: 1 },
    digest: 'd',
    sample: [],
    plans: [plan('archive'), plan('restore')],
  }));
});

describe('the Archived view of the hunt list', () => {
  it('reads the archived hunts, keeps the view in the address and offers Restore', async () => {
    renderAt('/hunts?tab=hunts');
    await shows(LIVE.objective);
    const chip = screen.getByTestId('hunts-archived-chip');
    expect(chip).toHaveAttribute('aria-pressed', 'false');
    fireEvent.click(chip);
    await shows(ARCHIVED.objective);
    expect(getHuntsMock.mock.lastCall?.[1]).toEqual({ archived: 'only' });
    expect(screen.getByTestId('loc').textContent).toContain('archived=only');
    expect(screen.getByTestId('hunts-archived-chip')).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByText(HUNTS_ARCHIVED_NOTE)).toBeTruthy();
    expect(rowsText()).not.toContain(LIVE.objective);

    const rowEl = screen.getAllByTestId('hunt-row')[0];
    fireEvent.click(within(rowEl).getByRole('checkbox'));
    await waitFor(() => expect(previewBulkMock).toHaveBeenCalled());
    expect(previewBulkMock.mock.lastCall?.[0]).toEqual({
      scope: 'hunts',
      ids: [{ type: 'hunt', id: ARCHIVED.id, seen: 'complete' }],
    });
    expect(await screen.findByTestId('bulk-restore')).toBeTruthy();
    // NEGATIVE CONTROL: the Archived view offers no Archive.
    expect(screen.queryByTestId('bulk-archive')).toBeNull();
  });

  it('opens on the Archived view from the address, and the live list offers Archive', async () => {
    renderAt('/hunts?tab=hunts&archived=only');
    await shows(ARCHIVED.objective);
    expect(getHuntsMock.mock.calls[0][1]).toEqual({ archived: 'only' });
    fireEvent.click(screen.getByTestId('hunts-archived-chip'));
    await shows(LIVE.objective);
    expect(getHuntsMock.mock.lastCall?.[1]).toBeUndefined();
    expect(screen.getByTestId('loc').textContent).not.toContain('archived');
    fireEvent.click(within(screen.getAllByTestId('hunt-row')[0]).getByRole('checkbox'));
    expect(await screen.findByTestId('bulk-archive')).toBeTruthy();
    expect(screen.queryByTestId('bulk-restore')).toBeNull();
  });
});
