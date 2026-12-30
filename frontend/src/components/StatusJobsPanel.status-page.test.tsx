// The rows of "Scheduled jobs" that stated no fact, or a second count
// (dogfood 2, WK2-11, WK2-05 and SS-22).
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getMe: vi.fn(),
  getConfig: vi.fn(),
  getAutoTriageStatus: vi.fn(),
  getDossierSweepHealth: vi.fn(),
  getDiscoveryScan: vi.fn(),
  getAuditVerifySchedule: vi.fn(),
  getQualityTrend: vi.fn(),
  getQualityEvalStatus: vi.fn(),
  getMaintenance: vi.fn(),
  getNeedsYou: vi.fn(),
  getHuntSchedules: vi.fn(),
  getHunts: vi.fn(),
}));

import * as api from '../lib/api';
import { JOB_TONE, StatusJobsPanel } from './StatusJobsPanel';

const { ApiError } = api;
const iso = (hoursAgo: number) => new Date(Date.now() - hoursAgo * 3_600_000).toISOString();
const TRIAGE = {
  active: false, total: 6, hunted: 4, skipped: 2, failed: 0, finished_at: iso(0.1), severities: ['high'],
  note: null, current: null, tool_calls: 31, schedule_enabled: true, schedule_interval_minutes: 5,
  auto_ack_enabled: true, auto_ack_threshold: 0.7,
} as api.AutoTriageStatus;

const ADMIN_ONLY = ['Discovery scan', 'Nightly quality eval', 'Backup'];

beforeEach(() => {
  vi.mocked(api.getMe).mockReset().mockResolvedValue({ username: 'root', role: 'admin', status: '' } as never);
  vi.mocked(api.getConfig).mockReset().mockResolvedValue({ groups: [], tokens: [], users: [], dangerHost: '' });
  vi.mocked(api.getAutoTriageStatus).mockReset().mockResolvedValue(TRIAGE);
  vi.mocked(api.getDossierSweepHealth).mockReset().mockResolvedValue({
    running: false, degraded: false, last_run: iso(3), error_count: 0, schedule_enabled: true, schedule_interval_hours: 24,
  });
  vi.mocked(api.getDiscoveryScan).mockReset().mockResolvedValue({
    running: false, last_scan: iso(5), last_summary: { errors: [] }, note: null,
  });
  vi.mocked(api.getAuditVerifySchedule).mockReset().mockResolvedValue({
    enabled: true, interval_hours: 24, window_days: 7, last_run: iso(2), broken: false, broken_since: null, detail: null,
  });
  vi.mocked(api.getQualityTrend).mockReset().mockResolvedValue({
    points: [],
    freshness: { latest_ts: null, scheduled: true, stale: false, last_attempt_at: null, last_exit_code: null, last_detail: null },
  });
  vi.mocked(api.getQualityEvalStatus).mockReset().mockResolvedValue({
    running: false, last_run: null, last_exit_code: null, last_detail: '',
  });
  vi.mocked(api.getMaintenance).mockReset().mockResolvedValue({
    backups: [], backups_dir: '/data/backups', blocklists_dir: '/data/blocklists', blocklists_refreshed: null, blocklist_files: 0,
  });
  vi.mocked(api.getNeedsYou).mockReset().mockResolvedValue({
    unread_shadow_hits: 0, leads_needing_decision: 0, total: 0, lead_auto_hunt: true,
  });
  vi.mocked(api.getHuntSchedules).mockReset().mockResolvedValue({ schedules: [], masterSwitchEnabled: false });
  vi.mocked(api.getHunts).mockReset().mockResolvedValue([]);
});

async function names(): Promise<string[]> {
  render(
    <MemoryRouter>
      <StatusJobsPanel />
    </MemoryRouter>,
  );
  const rows = await screen.findAllByTestId('status-job');
  return rows.map((r) => r.querySelector('[data-part="name"]')?.textContent ?? '');
}
const row = (name: string) =>
  screen.getAllByTestId('status-job').find((r) => within(r).queryByText(name, { selector: '[data-part="name"]' }))!;

describe('the jobs that only an admin can read (WK2-11, E-24)', () => {
  it('gives an analyst one line and no row for them', async () => {
    vi.mocked(api.getMe).mockResolvedValue({ username: 'ana', role: 'analyst', status: '' } as never);
    const shown = await names();
    expect(shown).toHaveLength(5);
    for (const name of ADMIN_ONLY) expect(shown).not.toContain(name);
    expect(screen.getByTestId('jobs-admin-only').textContent).toBe(
      'Only an admin can read these jobs: Discovery scan, Nightly quality eval, and Backup.',
    );
    expect(screen.queryByText('unknown')).toBeNull();
  });

  it('names one refused job in the singular', async () => {
    vi.mocked(api.getMaintenance).mockRejectedValue(new ApiError('admin only', 403, 'admin_required'));
    expect(await names()).not.toContain('Backup');
    expect(screen.getByTestId('jobs-admin-only').textContent).toBe('Only an admin can read this job: Backup.');
  });

  it('keeps the row of a read that failed for another reason', async () => {
    vi.mocked(api.getDiscoveryScan).mockRejectedValue(new ApiError('boom', 500));
    vi.mocked(api.getMaintenance).mockRejectedValue(new ApiError('demo', 403, 'demo_mode'));
    expect(await names()).toHaveLength(8);
    expect(row('Discovery scan').textContent).toContain('soc-ai could not read this job.');
    expect(within(row('Discovery scan')).getByTestId('job-state').textContent).toBe('unknown');
    expect(row('Backup').textContent).toContain('The demo does not show this job.');
    expect(screen.queryByTestId('jobs-admin-only')).toBeNull();
  });
});

describe('a sweep in progress (WK2-05)', () => {
  it.each([
    ['with alerts', { total: 8, hunted: 1, finished_at: null }],
    ['with no alert to investigate', { total: 0, hunted: 0, skipped: 139, finished_at: null }],
    ['while it reads the alerts', {}],
  ])('gives no count, %s', async (_name, over) => {
    vi.mocked(api.getAutoTriageStatus).mockResolvedValue({ ...TRIAGE, active: true, ...over });
    await names();
    expect(within(row('Continuous Auto-Investigate')).getByTestId('job-result').textContent).toBe('A sweep is in progress.');
  });
});

describe('a backup with no archive (SS-22)', () => {
  it('reads "not found", with no time and no "unknown"', async () => {
    await names();
    const backup = row('Backup');
    expect(within(backup).getByTestId('job-state').textContent).toBe('not found');
    expect(within(backup).getByTestId('job-last-run').textContent).toBe('none');
    expect(within(backup).getByTestId('job-result').textContent).toBe('soc-ai finds no backup archive.');
    expect(JOB_TONE['not found']).toBe('neutral');
  });
});
