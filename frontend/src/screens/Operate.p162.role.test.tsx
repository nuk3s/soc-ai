// Status by role (dogfood of 1.6.2, SS-01). An analyst saw 15 links to
// Settings, and each one opened a refusal. Two more panels held only a prompt
// to sign in as an admin. The panel of the dependencies has its own test.
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const answers = vi.hoisted(() => ({ role: 'analyst' as string | null, conflicts: 0, fresh: false }));

vi.mock('../lib/api', async (importOriginal) => {
  const real = await importOriginal<typeof import('../lib/api')>();
  const forbidden = () => Promise.reject(new real.ApiError('admin only', 403, 'admin_required'));
  const adminOnly = <T,>(value: T) => vi.fn(() => (answers.role === 'admin' ? Promise.resolve(value) : forbidden()));
  return {
    ...real,
    getMe: vi.fn(() =>
      answers.role === null
        ? Promise.reject(new Error('502'))
        : Promise.resolve({ username: 'ana', role: answers.role, status: '' }),
    ),
    getHuntCatalog: vi.fn(() =>
      Promise.resolve({
        specs: [],
        sweeps_enabled: !answers.fresh,
        sweep_interval_minutes: 60,
        sweep_window_minutes: 1440,
        last_sweep_at: null,
      }),
    ),
    getStrandedEscalations: vi.fn().mockResolvedValue({ claims: [], total: 0, settling_minutes: 15 }),
    getAnalyticHits: vi.fn().mockResolvedValue({ hits: [], counts: { all: 0, unread: 0, live: 0, shadow: 0 } }),
    listInvestigations: vi.fn().mockResolvedValue({
      rows: [], total: 0, running: 0, truePositives: 0, totalAll: 0, active: false, limit: 500, offset: 0,
    }),
    getDossierConflicts: vi.fn(() => Promise.resolve({ pending: answers.conflicts, rows: [] })),
    getAutoTriageStatus: vi.fn().mockResolvedValue({ active: false, hunted: 0, total: 0, skipped: 0, failed: 0 }),
    getDossierSweepHealth: vi.fn().mockResolvedValue({ running: false, degraded: false, last_run: null, error_count: 0 }),
    getAuditVerifySchedule: vi.fn().mockRejectedValue(new Error('502')),
    getNeedsYou: vi.fn().mockRejectedValue(new Error('502')),
    getHuntSchedules: vi.fn().mockRejectedValue(new Error('502')),
    getHunts: vi.fn().mockResolvedValue([]),
    getPreflight: vi.fn(() =>
      Promise.resolve({
        status: answers.fresh ? 'degraded' : 'green',
        failing: answers.fresh ? 1 : 0,
        warned: answers.fresh ? 2 : 0,
        checked_at: new Date().toISOString(),
      }),
    ),
    getConfig: adminOnly({ groups: [], tokens: [], users: [], dangerHost: '' }),
    getDiscoveryScan: adminOnly({ running: false, last_scan: null, last_summary: null, note: null }),
    getMaintenance: adminOnly({
      backups: [], backups_dir: '', blocklists_dir: '', blocklists_refreshed: null, blocklist_files: 0,
    }),
    getDataSources: adminOnly({ sources: [] }),
    getQualityTrend: adminOnly({
      points: [],
      freshness: {
        latest_ts: null, scheduled: false, stale: false, last_attempt_at: null, last_exit_code: null, last_detail: null,
      },
    }),
    getQualityEvalStatus: adminOnly({ running: false }),
    getDetectionTuningSummary: adminOnly({ pending: 0 }),
  };
});
vi.mock('../components/StatusDependenciesPanel', () => ({ StatusDependenciesPanel: () => null }));

import { getMe } from '../lib/api';
import { SessionProvider, useSession } from '../shell/Session';
import { Operate } from './Operate';

const LINE = 'An admin changes these values in Settings.';

/** The page after the gate of the shell, so the first paint knows the role. */
function Gate() {
  return useSession().status === 'ready' ? <Operate /> : null;
}

/** `fresh` is a default installation: the analytic sweep is off, and the setup
 *  checks have findings. */
async function mount(role: string | null, conflicts = 0, fresh = false) {
  Object.assign(answers, { role, conflicts, fresh });
  render(
    <MemoryRouter initialEntries={['/operate']}>
      <SessionProvider>
        <Gate />
      </SessionProvider>
    </MemoryRouter>,
  );
  await screen.findAllByTestId('status-job');
  await screen.findByText('Nothing is waiting.');
}

const settingsLinks = () =>
  screen.getAllByRole('link').filter((a) => (a.getAttribute('href') ?? '').startsWith('/config'));

beforeEach(() => {
  vi.mocked(getMe).mockClear();
});

describe('Status by role', () => {
  it.each(['analyst', 'token'])('shows the role %s no link to Settings and no admin panel', async (role) => {
    await mount(role);
    expect(settingsLinks().map((a) => a.getAttribute('aria-label') ?? a.textContent)).toEqual([]);
    for (const title of ['Checks in Settings', 'Verdict quality', 'Enrichment posture']) {
      expect(screen.queryByRole('heading', { name: title })).toBeNull();
    }
    expect(screen.queryByText(/Sign in as an admin/)).toBeNull();
    // One line at the end of the page says who changes the values.
    const line = screen.getByText(LINE);
    const panels = screen.getByRole('heading', { name: 'Escalations awaiting an answer' });
    expect(panels.compareDocumentPosition(line) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    // One line names the three jobs that only an admin can read (dogfood 2, E-24).
    expect(screen.getAllByTestId('status-job')).toHaveLength(5);
    expect(screen.getByTestId('jobs-admin-only')).toBeTruthy();
  });

  // Each panel keeps the rule on a default installation too.
  it.each(['analyst', 'token'])('shows the role %s no link to Settings on a default installation', async (role) => {
    await mount(role, 2, true);
    await screen.findByText(/An admin can see the details in Settings/);
    await screen.findByText(/an admin can turn on Analytic sweeps in Settings/);
    expect(settingsLinks().map((a) => a.textContent)).toEqual([]);
  });

  // NEGATIVE CONTROLS. The demo shows each admin control, and the server
  // refuses what an unknown role must not read.
  it.each([['admin', 11], ['demo', 11], [null, 8]])('keeps the whole page for the role %s', async (role, links) => {
    await mount(role);
    for (const title of ['Checks in Settings', 'Verdict quality', 'Enrichment posture']) {
      expect(screen.getByRole('heading', { name: title })).toBeTruthy();
    }
    // The server refuses three job reads of the unknown role, so three rows go.
    expect(settingsLinks().length).toBeGreaterThanOrEqual(links);
    expect(screen.queryByText(LINE)).toBeNull();
  });

  // No panel stands beside an empty half.
  it.each([
    [0, true],
    [2, false],
  ])('fills the rows of an analyst with %s disagreements', async (conflicts, full) => {
    await mount('analyst', conflicts);
    if (conflicts) await screen.findByTestId('dossier-nudge');
    const panel = screen.getByRole('heading', { name: 'Auto-Investigate' }).closest('.rounded-panel');
    await waitFor(() => expect(panel?.className.includes('md:col-span-2')).toBe(full));
  });
});
