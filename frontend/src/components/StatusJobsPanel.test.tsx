// The Status page's job list: one row per job that runs with no operator
// (H1-D14, R5-I4). Each row holds the state, the last run, the last result and
// a link to the setting that turns the job on or off.
//
// Before this panel the page listed the analytic sweep and nothing else.
// Continuous Auto-Investigate, the dossier sweep, the discovery scan, the
// audit-chain check, the nightly eval and the backup ran, failed or stopped
// with no trace on the page whose job is to say "is it running?".
//
// The rule the tests below hold hardest: a read that failed, or a read the
// caller may not make, never renders as "on". Every fixture time is relative
// to now.
import { act, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getConfig: vi.fn(),
  getAutoTriageStatus: vi.fn(),
  getDossierSweepHealth: vi.fn(),
  getDiscoveryScan: vi.fn(),
  getAuditVerifySchedule: vi.fn(),
  getQualityTrend: vi.fn(),
  getQualityEvalStatus: vi.fn(),
  getMaintenance: vi.fn(),
}));

import {
  ApiError,
  getAuditVerifySchedule,
  getAutoTriageStatus,
  getConfig,
  getDiscoveryScan,
  getDossierSweepHealth,
  getMaintenance,
  getQualityEvalStatus,
  getQualityTrend,
  type AutoTriageStatus,
  type QualityTrend,
} from '../lib/api';
import type { Config } from '../lib/types';
import { StatusJobsPanel } from './StatusJobsPanel';
import { utcStamp } from '../lib/timeRange';

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const ON: Record<string, boolean | number> = {
  auto_triage_schedule_enabled: true,
  auto_triage_schedule_interval_minutes: 5,
  dossier_enabled: true,
  dossier_schedule_enabled: true,
  dossier_schedule_interval_hours: 24,
  discovery_enabled: true,
  discovery_schedule_enabled: true,
  discovery_schedule_interval_hours: 24,
  audit_verify_schedule_enabled: true,
  audit_verify_schedule_interval_hours: 24,
  eval_nightly_enabled: true,
  eval_nightly_hour_utc: 3,
};

function config(values: Record<string, boolean | number>): Config {
  return {
    groups: [
      {
        title: 'Everything',
        items: Object.entries(values).map(([key, value]) => ({
          key,
          label: key,
          help: '',
          source: 'env' as const,
          apply: 'hot-apply' as const,
          type: typeof value === 'boolean' ? ('toggle' as const) : ('number' as const),
          value,
          day1: true,
        })),
      },
    ],
    tokens: [],
    users: [],
    dangerHost: '',
  };
}

const TRIAGE: AutoTriageStatus = {
  active: false,
  total: 6,
  hunted: 4,
  skipped: 2,
  failed: 0,
  finished_at: iso(8 * MIN),
  severities: ['critical', 'high'],
  note: null,
  current: null,
  tool_calls: 31,
  degraded: false,
  grid_errors: [],
};

const TREND: QualityTrend = {
  points: [],
  freshness: {
    latest_ts: iso(20 * HOUR),
    scheduled: true,
    stale: false,
    last_attempt_at: iso(20 * HOUR),
    last_exit_code: 0,
    last_detail: null,
  },
};

const NAMES = [
  'Continuous Auto-Investigate',
  'Dossier sweep',
  'Discovery scan',
  'Audit chain check',
  'Nightly quality eval',
  'Nightly backup',
];

beforeEach(() => {
  vi.mocked(getConfig).mockReset().mockResolvedValue(config(ON));
  vi.mocked(getAutoTriageStatus).mockReset().mockResolvedValue(TRIAGE);
  vi.mocked(getDossierSweepHealth).mockReset().mockResolvedValue({
    running: false,
    degraded: false,
    last_run: iso(3 * HOUR),
    error_count: 0,
  });
  vi.mocked(getDiscoveryScan).mockReset().mockResolvedValue({
    running: false,
    last_scan: iso(5 * HOUR),
    last_summary: { hosts_found: 12, errors: [] },
    note: null,
  });
  vi.mocked(getAuditVerifySchedule).mockReset().mockResolvedValue({
    enabled: true,
    interval_hours: 24,
    window_days: 7,
    last_run: iso(2 * HOUR),
    broken: false,
    broken_since: null,
    detail: null,
  });
  vi.mocked(getQualityTrend).mockReset().mockResolvedValue(TREND);
  vi.mocked(getQualityEvalStatus).mockReset().mockResolvedValue({
    running: false,
    last_run: null,
    last_exit_code: null,
    last_detail: '',
  });
  vi.mocked(getMaintenance).mockReset().mockResolvedValue({
    backups: [{ name: 'soc-ai-backup-a.tar.gz', size_bytes: 3 * 1024 * 1024, modified: iso(10 * HOUR) }],
    backups_dir: '/data/backups',
    blocklists_dir: '/data/blocklists',
    blocklists_refreshed: null,
    blocklist_files: 0,
  });
});

const mount = () =>
  render(
    <MemoryRouter>
      <StatusJobsPanel />
    </MemoryRouter>,
  );

function row(name: string): HTMLElement {
  const el = screen
    .getAllByTestId('status-job')
    .find((r) => within(r).queryByText(name, { selector: '[data-part="name"]' }));
  if (!el) throw new Error(`no job row named ${name}`);
  return el;
}
const state = (name: string) => within(row(name)).getByTestId('job-state').textContent;
const result = (name: string) => within(row(name)).getByTestId('job-result');
const lastRun = (name: string) => within(row(name)).getByTestId('job-last-run');

async function loaded() {
  await screen.findAllByTestId('status-job');
}

describe('StatusJobsPanel', () => {
  it('lists one row per unattended job, and no row for the two analytic sweeps', async () => {
    mount();
    await loaded();
    const names = screen
      .getAllByTestId('status-job')
      .map((r) => within(r).getByText(/./, { selector: '[data-part="name"]' }).textContent);
    expect(names).toEqual(NAMES);
    // The Analytics panel owns the analytic sweep and the profile sweep.
    expect(screen.queryByText(/analytic sweep$/i, { selector: '[data-part="name"]' })).toBeNull();
    expect(screen.queryByText(/profile sweep/i, { selector: '[data-part="name"]' })).toBeNull();
  });

  it('a sound install reads on, with a relative last run, an absolute title and a result', async () => {
    mount();
    await loaded();
    for (const name of NAMES) expect(state(name)).toBe('on');
    expect(lastRun('Continuous Auto-Investigate')).toHaveTextContent('8m ago');
    expect(lastRun('Continuous Auto-Investigate').getAttribute('title')).toMatch(/\d{4}-\d{2}-\d{2} \d{2}:\d{2}/);
    expect(result('Continuous Auto-Investigate')).toHaveTextContent('The last batch checked 8 alerts. It investigated 4.');
    expect(result('Dossier sweep')).toHaveTextContent('The last sweep finished with no error.');
    expect(result('Discovery scan')).toHaveTextContent('The last scan finished with no error.');
    expect(result('Nightly quality eval')).toHaveTextContent('The last eval wrote a trend point.');
    expect(result('Nightly backup')).toHaveTextContent('The last backup wrote 3.0 MiB.');
    expect(within(row('Continuous Auto-Investigate')).getByText('every 5 minutes')).toBeInTheDocument();
    expect(within(row('Nightly quality eval')).getByText('every day at 03:00 UTC')).toBeInTheDocument();
  });

  it('links each row to the setting that turns the job on or off', async () => {
    mount();
    await loaded();
    const hrefs = NAMES.map((n) => within(row(n)).getByRole('link').getAttribute('href'));
    expect(hrefs).toEqual([
      '/config#triage-automation',
      '/config#host-dossier',
      '/config#discovery',
      '/config#audit-trail',
      '/config#quality',
      '/config#maintenance',
    ]);
    expect(within(row('Dossier sweep')).getByRole('link')).toHaveAccessibleName(
      'Open the Dossier sweep setting',
    );
  });

  it('a job whose setting is off reads off, and the discovery row needs both switches', async () => {
    vi.mocked(getConfig).mockResolvedValue(
      config({ ...ON, auto_triage_schedule_enabled: false, discovery_schedule_enabled: false }),
    );
    mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('off');
    expect(state('Discovery scan')).toBe('off');
    // Off, a cadence would claim a schedule that is not running.
    expect(within(row('Continuous Auto-Investigate')).queryByText(/every/)).toBeNull();
    expect(state('Dossier sweep')).toBe('on');
  });

  it('a run that could not read the grid reads failed, with the failed queries in the title', async () => {
    vi.mocked(getAutoTriageStatus).mockResolvedValue({
      ...TRIAGE,
      total: 0,
      hunted: 0,
      degraded: true,
      grid_errors: ['severity critical'],
    });
    mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('failed');
    expect(result('Continuous Auto-Investigate')).toHaveTextContent('The last batch could not read the grid.');
    expect(result('Continuous Auto-Investigate').getAttribute('title')).toContain('severity critical');
  });

  it('a run with failed investigations reads failed and counts them', async () => {
    vi.mocked(getAutoTriageStatus).mockResolvedValue({ ...TRIAGE, hunted: 3, failed: 2 });
    mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('failed');
    expect(result('Continuous Auto-Investigate')).toHaveTextContent(
      'The last batch checked 8 alerts. It investigated 3. 2 investigations failed.',
    );
  });

  it('a running job reads running, whatever its last result', async () => {
    // A batch in progress: the server cleared finished_at and keeps the
    // finish of the last batch in last_finished_at (SH3).
    vi.mocked(getAutoTriageStatus).mockResolvedValue({
      ...TRIAGE,
      active: true,
      hunted: 1,
      total: 5,
      finished_at: null,
      last_finished_at: iso(8 * MIN),
    });
    vi.mocked(getQualityEvalStatus).mockResolvedValue({
      running: true,
      last_run: null,
      last_exit_code: null,
      last_detail: '',
    });
    mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('running');
    expect(result('Continuous Auto-Investigate')).toHaveTextContent(
      'A batch is in progress. It investigated 1 of 5 alerts.',
    );
    expect(lastRun('Continuous Auto-Investigate')).toHaveTextContent('8m ago');
    expect(state('Nightly quality eval')).toBe('running');
  });

  // Usability study 2026-11-22, E3. During a batch of 139 skipped alerts the
  // row read "running · never · A run is in progress. It investigated 0 of 0
  // alerts." The Dashboard named the batch of 6 minutes before.
  it('keeps the finish of the last batch during a batch, and states what the batch checked (SH3)', async () => {
    vi.mocked(getAutoTriageStatus).mockResolvedValue({
      ...TRIAGE,
      active: true,
      total: 0,
      hunted: 0,
      skipped: 139,
      finished_at: null,
      last_finished_at: iso(6 * MIN),
    });
    const first = mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('running');
    expect(lastRun('Continuous Auto-Investigate')).toHaveTextContent('6m ago');
    expect(result('Continuous Auto-Investigate')).toHaveTextContent(
      'A batch is in progress. It checked 139 alerts. None needs an investigation.',
    );
    expect(result('Continuous Auto-Investigate').textContent).not.toContain('0 of 0');
    first.unmount();

    // The batch reads the grid: the counts are still those of the last batch.
    vi.mocked(getAutoTriageStatus).mockResolvedValue({ ...TRIAGE, active: true, last_finished_at: TRIAGE.finished_at });
    const second = mount();
    await loaded();
    expect(result('Continuous Auto-Investigate')).toHaveTextContent('A batch is in progress. It reads the alerts.');
    expect(lastRun('Continuous Auto-Investigate')).toHaveTextContent('8m ago');
    second.unmount();

    // Between batches the row states the batch as the Dashboard does.
    vi.mocked(getAutoTriageStatus).mockResolvedValue({
      ...TRIAGE,
      total: 0,
      hunted: 0,
      skipped: 139,
      last_finished_at: TRIAGE.finished_at,
    });
    mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('on');
    expect(result('Continuous Auto-Investigate')).toHaveTextContent('The last batch checked 139 alerts. It investigated 0.');
  });

  it('states never during the first batch, and for an older server that sends no last finish', async () => {
    // NEGATIVE CONTROL: no batch finished, so the row invents no time.
    vi.mocked(getAutoTriageStatus).mockResolvedValue({
      ...TRIAGE,
      active: true,
      finished_at: null,
      last_finished_at: null,
    });
    const first = mount();
    await loaded();
    expect(lastRun('Continuous Auto-Investigate')).toHaveTextContent('never');
    first.unmount();
    const { last_finished_at: _gone, ...older } = { ...TRIAGE, active: true, finished_at: null, last_finished_at: null };
    vi.mocked(getAutoTriageStatus).mockResolvedValue(older);
    mount();
    await loaded();
    expect(lastRun('Continuous Auto-Investigate')).toHaveTextContent('never');
  });

  it('a sweep or a scan that recorded errors reads failed with the count', async () => {
    vi.mocked(getDossierSweepHealth).mockResolvedValue({
      running: false,
      degraded: true,
      last_run: iso(1 * HOUR),
      error_count: 3,
    });
    vi.mocked(getDiscoveryScan).mockResolvedValue({
      running: false,
      last_scan: iso(1 * HOUR),
      last_summary: { errors: ['the scan failed. See the server logs.'] },
      note: null,
    });
    mount();
    await loaded();
    expect(state('Dossier sweep')).toBe('failed');
    expect(result('Dossier sweep')).toHaveTextContent('The last sweep recorded 3 errors.');
    expect(state('Discovery scan')).toBe('failed');
    expect(result('Discovery scan')).toHaveTextContent('The last scan recorded 1 error.');
    expect(result('Discovery scan').getAttribute('title')).toContain('See the server logs');
  });

  it('an audit break reads failed, and no break reads as no break on record', async () => {
    vi.mocked(getAuditVerifySchedule).mockResolvedValue({
      enabled: true,
      interval_hours: 24,
      window_days: 7,
      last_run: iso(1 * HOUR),
      broken: true,
      broken_since: iso(2 * DAY),
      detail: '2 records claim sequence 503.',
    });
    mount();
    await loaded();
    expect(state('Audit chain check')).toBe('failed');
    expect(result('Audit chain check')).toHaveTextContent('The last check found a break in the chain.');
    expect(result('Audit chain check').getAttribute('title')).toContain('2 records claim sequence 503.');
  });

  it('an audit check that could not read the index reads unknown, and a clean one intact', async () => {
    const base = {
      enabled: true,
      interval_hours: 24,
      window_days: 7,
      last_run: iso(1 * HOUR),
      broken: false,
      broken_since: null,
      detail: null,
    };
    vi.mocked(getAuditVerifySchedule).mockResolvedValue({ ...base, last_outcome: 'not_checked' });
    const { unmount } = mount();
    await loaded();
    expect(state('Audit chain check')).toBe('unknown');
    expect(result('Audit chain check')).toHaveTextContent('The last check could not read the audit index.');
    unmount();

    vi.mocked(getAuditVerifySchedule).mockResolvedValue({ ...base, last_outcome: 'intact' });
    mount();
    await loaded();
    expect(state('Audit chain check')).toBe('on');
    expect(result('Audit chain check')).toHaveTextContent('The last check found the chain intact.');
  });

  it('an empty window while the audit writes failed reads failed, never intact', async () => {
    // Production 2026-12-12: the grid refused every audit write for five days,
    // and the check read the empty window as a clean one.
    vi.mocked(getAuditVerifySchedule).mockResolvedValue({
      enabled: true,
      interval_hours: 24,
      window_days: 7,
      last_run: iso(1 * HOUR),
      broken: false,
      broken_since: null,
      detail: null,
      last_outcome: 'writes_failing',
    });
    mount();
    await loaded();
    expect(state('Audit chain check')).toBe('failed');
    expect(result('Audit chain check')).toHaveTextContent(
      'The audit index holds no record for the window. soc-ai cannot write the audit trail.',
    );
    expect(result('Audit chain check')).not.toHaveTextContent(/intact/i);
  });

  // Review 2026-12-12, round 3: a check of an empty window with no failed
  // write read "The last check found the chain intact." for a day.
  it('an empty window with no failed write reads unknown, never intact', async () => {
    vi.mocked(getAuditVerifySchedule).mockResolvedValue({
      enabled: true,
      interval_hours: 24,
      window_days: 7,
      last_run: iso(1 * HOUR),
      broken: false,
      broken_since: null,
      detail: null,
      last_outcome: 'empty',
    });
    mount();
    await loaded();
    expect(state('Audit chain check')).toBe('unknown');
    expect(result('Audit chain check')).toHaveTextContent('The audit index holds no record for the window.');
    expect(result('Audit chain check')).not.toHaveTextContent(/intact|clean/i);
  });

  it('an audit check with no alarm claims no clean result', async () => {
    mount();
    await loaded();
    // The loop stamps a check that could not read the index like a clean one.
    // "Intact" would be a claim the route cannot back.
    expect(result('Audit chain check')).toHaveTextContent('No break is on record since soc-ai started.');
    expect(result('Audit chain check')).not.toHaveTextContent(/intact|clean/i);
  });

  it('the nightly eval reads its exit code', async () => {
    vi.mocked(getQualityTrend).mockResolvedValue({
      ...TREND,
      freshness: { ...TREND.freshness, last_exit_code: 2, last_detail: 'no eligible alerts' },
    });
    const { unmount } = mount();
    await loaded();
    expect(state('Nightly quality eval')).toBe('on');
    expect(result('Nightly quality eval')).toHaveTextContent('The last eval found no alert to grade.');
    unmount();

    vi.mocked(getQualityTrend).mockResolvedValue({
      ...TREND,
      freshness: { ...TREND.freshness, last_exit_code: 5, last_detail: 'APIConnectionError: refused' },
    });
    mount();
    await loaded();
    expect(state('Nightly quality eval')).toBe('failed');
    expect(result('Nightly quality eval')).toHaveTextContent('The last eval failed.');
    expect(result('Nightly quality eval').getAttribute('title')).toContain('APIConnectionError');
  });

  it('the backup row reads the newest archive: stale is failed, none is unknown', async () => {
    vi.mocked(getMaintenance).mockResolvedValue({
      backups: [{ name: 'soc-ai-backup-b.tar.gz', size_bytes: 1024, modified: iso(3 * DAY) }],
      backups_dir: '/data/backups',
      blocklists_dir: '/data/blocklists',
      blocklists_refreshed: null,
      blocklist_files: 0,
    });
    const { unmount } = mount();
    await loaded();
    expect(state('Nightly backup')).toBe('failed');
    expect(result('Nightly backup')).toHaveTextContent('The newest archive is 3 days old.');
    unmount();

    vi.mocked(getMaintenance).mockResolvedValue({
      backups: [],
      backups_dir: '/data/backups',
      blocklists_dir: '/data/blocklists',
      blocklists_refreshed: null,
      blocklist_files: 0,
    });
    mount();
    await loaded();
    expect(state('Nightly backup')).toBe('unknown');
    expect(result('Nightly backup')).toHaveTextContent('soc-ai finds no archive in /data/backups.');
    expect(lastRun('Nightly backup')).toHaveTextContent('never');
  });

  it('a job on its schedule that missed two intervals reads failed as overdue', async () => {
    vi.mocked(getDossierSweepHealth).mockResolvedValue({
      running: false,
      degraded: false,
      last_run: iso(3 * DAY),
      error_count: 0,
    });
    mount();
    await loaded();
    expect(state('Dossier sweep')).toBe('failed');
    expect(result('Dossier sweep')).toHaveTextContent('The job is overdue. It runs every day.');
  });

  it('a failed status read reads unknown though the setting is on', async () => {
    vi.mocked(getAutoTriageStatus).mockRejectedValue(new Error('502'));
    mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('unknown');
    expect(lastRun('Continuous Auto-Investigate')).toHaveTextContent('unknown');
    expect(result('Continuous Auto-Investigate')).toHaveTextContent('soc-ai could not read this job.');
  });

  it('an analyst sees each admin-only job as unknown with the reason, never as on', async () => {
    const forbidden = () => Promise.reject(new ApiError('admin only', 403, 'admin_required'));
    vi.mocked(getConfig).mockImplementation(forbidden);
    vi.mocked(getDiscoveryScan).mockImplementation(forbidden);
    vi.mocked(getQualityTrend).mockImplementation(forbidden);
    vi.mocked(getQualityEvalStatus).mockImplementation(forbidden);
    vi.mocked(getMaintenance).mockImplementation(forbidden);
    mount();
    await loaded();
    for (const name of ['Discovery scan', 'Nightly quality eval', 'Nightly backup']) {
      expect(state(name)).toBe('unknown');
      expect(result(name)).toHaveTextContent('Only an admin can read this job.');
    }
    // The status reads are open to an analyst. The on/off switch is not, so
    // the state stays unknown and the result still says what the run did.
    expect(state('Continuous Auto-Investigate')).toBe('unknown');
    expect(result('Continuous Auto-Investigate')).toHaveTextContent('The last batch checked 8 alerts. It investigated 4.');
    expect(state('Dossier sweep')).toBe('unknown');
    // The audit route carries its own switch, so that row can say on.
    expect(state('Audit chain check')).toBe('on');
    expect(screen.queryAllByText('on', { selector: '[data-testid="job-state"]' })).toHaveLength(1);
  });
});

// A failed alert waits before its next automatic run, five failures with one
// error open an alarm, and five in a row pause the scheduled runs
// (soc_ai/webui/autotriage_health.py). The row says so, and the title names
// the error.
describe('StatusJobsPanel Auto-Investigate health', () => {
  const ERROR = 'ModelHTTPError in synth_first_round1';

  it('a paused job reads failed and names the pause', async () => {
    vi.mocked(getAutoTriageStatus).mockResolvedValue({
      ...TRIAGE,
      hunted: 0,
      failed: 5,
      finished_at: iso(30 * MIN),
      paused_until: new Date(Date.now() + 10 * MIN).toISOString(),
      failed_in_a_row: 5,
      alarm_error: ERROR,
      alarm_failures: 5,
    });
    mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('failed');
    const text = result('Continuous Auto-Investigate');
    expect(text.textContent).toMatch(/^Paused until /);
    expect(text).toHaveTextContent('The last 5 investigations failed.');
    expect(text.getAttribute('title')).toBe(ERROR);
    // The finished_at is two intervals old, and the pause is the reason.
    expect(text.textContent).not.toContain('overdue');
  });

  it('measures an overdue run from the end of a pause that ran out', async () => {
    // The pause ended 2 minutes ago, and the next scheduled run comes within
    // one interval. The last run is 20 minutes old, and that is no missed run.
    const ranOut = {
      ...TRIAGE,
      hunted: 0,
      failed: 5,
      finished_at: iso(20 * MIN),
      paused_until: null,
      failed_in_a_row: 0,
      alarm_error: ERROR,
      alarm_failures: 5,
    };
    vi.mocked(getAutoTriageStatus).mockResolvedValue({ ...ranOut, pause_ends: iso(2 * MIN) });
    const first = mount();
    await loaded();
    expect(result('Continuous Auto-Investigate').textContent).not.toContain('overdue');
    expect(result('Continuous Auto-Investigate')).toHaveTextContent('5 investigations failed with the same error.');
    first.unmount();

    // Two intervals after the end of the pause with no run: that is overdue.
    vi.mocked(getAutoTriageStatus).mockResolvedValue({ ...ranOut, pause_ends: iso(11 * MIN) });
    mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('failed');
    expect(result('Continuous Auto-Investigate')).toHaveTextContent(
      'The job is overdue. It runs every 5 minutes.',
    );
  });

  it('an open alarm and the retry limit read failed', async () => {
    vi.mocked(getAutoTriageStatus).mockResolvedValue({ ...TRIAGE, alarm_error: ERROR, alarm_failures: 7 });
    const first = mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('failed');
    expect(result('Continuous Auto-Investigate')).toHaveTextContent('7 investigations failed with the same error.');
    expect(result('Continuous Auto-Investigate').getAttribute('title')).toBe(ERROR);
    first.unmount();

    vi.mocked(getAutoTriageStatus).mockResolvedValue({
      ...TRIAGE,
      total: 0,
      hunted: 0,
      skipped: 2,
      skipped_reasons: { retry_limit: 2 },
    });
    const second = mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('failed');
    expect(result('Continuous Auto-Investigate')).toHaveTextContent(
      'The last batch checked 2 alerts. It investigated 0. 2 alerts reached the retry limit.',
    );
    second.unmount();

    vi.mocked(getAutoTriageStatus).mockResolvedValue({ ...TRIAGE, skipped_reasons: { retry_limit: 1 } });
    mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('failed');
    expect(result('Continuous Auto-Investigate')).toHaveTextContent(
      'The last batch checked 8 alerts. It investigated 4. 1 alert reached the retry limit.',
    );
  });

  it('a run that held every alert back names the alerts that wait to retry', async () => {
    // "found no alert to investigate" over two failed alerts is a false
    // all-clear. The alerts wait inside their retry limit, so the row stays ok.
    vi.mocked(getAutoTriageStatus).mockResolvedValue({
      ...TRIAGE,
      total: 0,
      hunted: 0,
      skipped: 2,
      skipped_reasons: { retry_wait: 2 },
    });
    const first = mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('on');
    expect(result('Continuous Auto-Investigate')).toHaveTextContent(
      'The last batch checked 2 alerts. It investigated 0. 2 failed alerts wait to retry.',
    );
    expect(result('Continuous Auto-Investigate').textContent).not.toContain('found no alert');
    first.unmount();

    vi.mocked(getAutoTriageStatus).mockResolvedValue({
      ...TRIAGE,
      total: 0,
      hunted: 0,
      skipped: 2,
      skipped_reasons: { retry_wait: 1, retry_limit: 1 },
    });
    mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('failed');
    expect(result('Continuous Auto-Investigate')).toHaveTextContent(
      'The last batch checked 2 alerts. It investigated 0. 1 failed alert waits to retry. 1 alert reached the retry limit.',
    );
  });
});

// An acknowledge that the audit trail refused pauses every automatic
// acknowledge (autotriage_health.WritePause). Production, 2026-12-12: the loop
// tried the same alerts about 270 times each, and the status showed nothing.
describe('StatusJobsPanel automatic acknowledge pause', () => {
  // Walk 2026-12-12: the row said "Automatic acknowledge is paused since ...",
  // "The audit trail cannot be written." and "12 alerts wait for it.". The
  // time of the next test acknowledge was in the hover text only.
  it('names the pause, its cause, the alerts that wait and the next test', async () => {
    const since = iso(30 * MIN);
    const until = iso(-10 * MIN);
    vi.mocked(getAutoTriageStatus).mockResolvedValue({
      ...TRIAGE,
      inherited_refused: { ack_paused: 12 },
      ack_paused_since: since,
      ack_paused_until: until,
      ack_pause_cause: 'audit',
    });
    const first = mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('failed');
    expect(result('Continuous Auto-Investigate')).toHaveTextContent(
      `soc-ai paused automatic acknowledge at ${utcStamp(since)}. soc-ai cannot write the audit trail. ` +
        `12 alerts wait for automatic acknowledge. soc-ai tests one acknowledge at ${utcStamp(until)}.`,
    );
    first.unmount();

    vi.mocked(getAutoTriageStatus).mockResolvedValue({
      ...TRIAGE,
      inherited_refused: { ack_paused: 1 },
      ack_paused_since: since,
      ack_paused_until: iso(MIN),
      ack_pause_cause: 'grid',
    });
    mount();
    await loaded();
    // The test time has passed, so the row names no test.
    expect(result('Continuous Auto-Investigate').textContent).toBe(
      `soc-ai paused automatic acknowledge at ${utcStamp(since)}. Security Onion did not accept an acknowledge. ` +
        '1 alert waits for automatic acknowledge.',
    );
  });

  it('a closed pause leaves the row as before', async () => {
    vi.mocked(getAutoTriageStatus).mockResolvedValue({
      ...TRIAGE,
      inherited_refused: {},
      ack_paused_since: null,
      ack_paused_until: null,
      ack_pause_cause: null,
    });
    mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('on');
    expect(result('Continuous Auto-Investigate').textContent).not.toContain('automatic acknowledge');
  });

  // Review 2026-12-12: a pause whose wait is over, with no alert that waits,
  // read "failed" with no end when no later pass reached a write.
  it('a pause with its wait over and no alert that waits leaves the row as before', async () => {
    vi.mocked(getAutoTriageStatus).mockResolvedValue({
      ...TRIAGE,
      inherited_refused: {},
      ack_paused_since: iso(3 * DAY),
      ack_paused_until: iso(3 * DAY - MIN),
      ack_pause_cause: 'audit',
    });
    mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('on');
    expect(result('Continuous Auto-Investigate').textContent).not.toContain('automatic acknowledge');
  });

  it('a pause inside its wait shows with no alert that waits', async () => {
    vi.mocked(getAutoTriageStatus).mockResolvedValue({
      ...TRIAGE,
      inherited_refused: {},
      ack_paused_since: iso(MIN),
      ack_paused_until: iso(-MIN),
      ack_pause_cause: 'audit',
    });
    mount();
    await loaded();
    expect(state('Continuous Auto-Investigate')).toBe('failed');
    expect(result('Continuous Auto-Investigate').textContent).toMatch(
      /^soc-ai paused automatic acknowledge at .* UTC\. soc-ai cannot write the audit trail\. soc-ai tests one acknowledge at .* UTC\.$/,
    );
  });
});

describe('StatusJobsPanel on the public demo', () => {
  it('names the demo as the reason a job is hidden, and never asks for an admin', async () => {
    // The demo refuses every admin read with reason demo_mode. No visitor can
    // sign in there, so "Only an admin can read this job" sent them nowhere.
    const demo = () => Promise.reject(new ApiError('demo', 403, 'demo_mode'));
    vi.mocked(getConfig).mockImplementation(demo);
    vi.mocked(getDiscoveryScan).mockImplementation(demo);
    vi.mocked(getQualityTrend).mockImplementation(demo);
    vi.mocked(getQualityEvalStatus).mockImplementation(demo);
    vi.mocked(getMaintenance).mockImplementation(demo);
    mount();
    await loaded();
    for (const name of ['Discovery scan', 'Nightly quality eval', 'Nightly backup']) {
      expect(state(name)).toBe('unknown');
      expect(result(name)).toHaveTextContent('The demo does not show this job.');
    }
    expect(screen.queryByText('Only an admin can read this job.')).toBeNull();
  });
});

describe('StatusJobsPanel poll', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it('reads on the 5-minute tick, and a failed poll turns an on row to unknown', async () => {
    mount();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(getAutoTriageStatus).toHaveBeenCalledTimes(1);
    expect(state('Continuous Auto-Investigate')).toBe('on');

    vi.mocked(getAutoTriageStatus).mockRejectedValue(new Error('timeout'));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(299_000);
    });
    expect(getAutoTriageStatus).toHaveBeenCalledTimes(1);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1_000);
    });
    expect(getAutoTriageStatus).toHaveBeenCalledTimes(2);
    expect(state('Continuous Auto-Investigate')).toBe('unknown');
  });
});
