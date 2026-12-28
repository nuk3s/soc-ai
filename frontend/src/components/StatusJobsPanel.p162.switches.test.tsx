// The switch of a job for an analyst (dogfood of 1.6.2, SS-02, decision D-35).
// Two rows read Unknown beside a fresh result, because the switch came from
// GET /config, which is for an admin.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => {
  const real = await importOriginal<typeof import('../lib/api')>();
  const forbidden = () => Promise.reject(new real.ApiError('admin only', 403, 'admin_required'));
  return {
    ...real,
    getMe: vi.fn().mockResolvedValue({ username: 'ana', role: 'analyst', status: '' }),
    getConfig: vi.fn(forbidden),
    getAutoTriageStatus: vi.fn(),
    getDossierSweepHealth: vi.fn(),
    getDiscoveryScan: vi.fn(forbidden),
    getAuditVerifySchedule: vi.fn().mockRejectedValue(new Error('502')),
    getQualityTrend: vi.fn(forbidden),
    getQualityEvalStatus: vi.fn(forbidden),
    getMaintenance: vi.fn(forbidden),
    getNeedsYou: vi.fn().mockRejectedValue(new Error('502')),
    getHuntSchedules: vi.fn().mockRejectedValue(new Error('502')),
    getHunts: vi.fn().mockResolvedValue([]),
  };
});

import {
  getAutoTriageStatus,
  getConfig,
  getDossierSweepHealth,
  type AutoTriageStatus,
  type DossierSweepHealth,
} from '../lib/api';
import type { Config } from '../lib/types';
import { StatusJobsPanel } from './StatusJobsPanel';

const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const triage = (over: Partial<AutoTriageStatus>): AutoTriageStatus => ({
  active: false,
  total: 6,
  hunted: 4,
  skipped: 2,
  failed: 0,
  finished_at: iso(2 * 60_000),
  severities: [],
  note: null,
  current: null,
  tool_calls: 0,
  ...over,
});
const sweep = (over: Partial<DossierSweepHealth>): DossierSweepHealth => ({
  running: false,
  degraded: false,
  last_run: iso(HOUR),
  error_count: 0,
  ...over,
});

const AUTO = 'Continuous Auto-Investigate';
const DOSSIER = 'Dossier sweep';

async function rows(a: Partial<AutoTriageStatus>, d: Partial<DossierSweepHealth>) {
  vi.mocked(getAutoTriageStatus).mockResolvedValue(triage(a));
  vi.mocked(getDossierSweepHealth).mockResolvedValue(sweep(d));
  render(
    <MemoryRouter>
      <StatusJobsPanel />
    </MemoryRouter>,
  );
  const all = await screen.findAllByTestId('status-job');
  return (name: string) => {
    const row = all.find((r) => within(r).queryByText(name, { selector: '[data-part="name"]' }))!;
    return {
      state: within(row).getByTestId('job-state').textContent,
      result: within(row).getByTestId('job-result').textContent,
      text: row.textContent,
    };
  };
}

beforeEach(() => {
  vi.mocked(getConfig).mockClear();
});

describe('the switch of a job for an analyst', () => {
  it('reads On and the schedule from the two status answers', async () => {
    const row = await rows(
      { schedule_enabled: true, schedule_interval_minutes: 5 },
      { schedule_enabled: true, schedule_interval_hours: 24 },
    );
    expect(row(AUTO).state).toBe('on');
    expect(row(AUTO).text).toContain('every 5 minutes');
    expect(row(DOSSIER).state).toBe('on');
    expect(row(DOSSIER).text).toContain('every day');
  });

  it('reads Off from the two status answers, with no schedule', async () => {
    const row = await rows(
      { schedule_enabled: false, schedule_interval_minutes: 5 },
      { schedule_enabled: false, schedule_interval_hours: 24 },
    );
    expect(row(AUTO).state).toBe('off');
    expect(row(DOSSIER).state).toBe('off');
    expect(row(AUTO).text).not.toContain('every');
    // The last result stays on the row.
    expect(row(AUTO).result).toBe('The last sweep checked 8 alerts. It investigated 4.');
  });

  it('names an overdue sweep, because the interval is known', async () => {
    const row = await rows(
      { schedule_enabled: true, schedule_interval_minutes: 5 },
      { schedule_enabled: true, schedule_interval_hours: 6, last_run: iso(13 * HOUR) },
    );
    expect(row(DOSSIER).state).toBe('failed');
    expect(row(DOSSIER).result).toBe('The job is overdue. It runs every 6 hours.');
  });

  // NEGATIVE CONTROL. An older server states no switch, so the row invents none.
  it('reads Unknown from an older server', async () => {
    const row = await rows({}, {});
    expect(row(AUTO).state).toBe('unknown');
    expect(row(DOSSIER).state).toBe('unknown');
  });

  it('takes the status answer before the admin settings', async () => {
    const { getMe } = await import('../lib/api');
    vi.mocked(getMe).mockResolvedValueOnce({ username: 'root', role: 'admin', status: '' } as never);
    vi.mocked(getConfig).mockResolvedValueOnce({
      groups: [{ title: 'All', items: [{ key: 'auto_triage_schedule_enabled', value: false }] }],
    } as unknown as Config);
    const row = await rows({ schedule_enabled: true, schedule_interval_minutes: 60 }, {});
    expect(row(AUTO).state).toBe('on');
    expect(row(AUTO).text).toContain('every hour');
  });
});
