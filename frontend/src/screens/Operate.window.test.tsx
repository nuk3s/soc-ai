// The time filter of the Status page (bulk plan, decision 45). The default is
// 30 days. The filter scopes the failed investigations of Auto-Investigate and
// the escalations that wait on an answer, and each of the two states its
// window on screen. A custom window stays in the address.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { InvestigationList, InvestigationRow } from '../lib/types';

const listInvestigations = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHuntCatalog: vi.fn().mockResolvedValue({
    specs: [],
    sweeps_enabled: false,
    sweep_interval_minutes: 60,
    sweep_window_minutes: 1440,
    last_sweep_at: null,
  }),
  getStrandedEscalations: vi.fn(),
  getAnalyticHits: vi.fn().mockResolvedValue({ hits: [], counts: { all: 0, unread: 0, live: 0, shadow: 0 } }),
  listInvestigations,
  getDossierConflicts: vi.fn().mockResolvedValue({ pending: 0, rows: [] }),
  getQualityEvalStatus: vi.fn().mockResolvedValue({ running: false }),
  getAutoTriageStatus: vi.fn().mockResolvedValue({ active: false, hunted: 0, total: 0 }),
  getDataSources: vi.fn().mockResolvedValue({ sources: [] }),
  getQualityTrend: vi.fn().mockResolvedValue({ points: [] }),
  getDetectionTuningSummary: vi.fn().mockResolvedValue({ pending: 0 }),
  getMe: vi.fn().mockResolvedValue({ username: 'ana', role: 'analyst', status: '' }),
  getPreflight: vi.fn().mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-08-19T00:00:00+00:00' }),
  getPreflightDetail: vi.fn().mockResolvedValue({ rows: [], checked_at: '2026-08-19T00:00:00+00:00' }),
}));

vi.mock('../components/StatusDependenciesPanel', () => ({ StatusDependenciesPanel: () => null }));
vi.mock('../components/StatusJobsPanel', () => ({ StatusJobsPanel: () => null }));

import { getStrandedEscalations } from '../lib/api';
import { Operate } from './Operate';

const DAY = 86_400_000;

const failed = (id: string): InvestigationRow => ({
  id,
  name: `Investigation ${id}`,
  kind: 'suricata',
  verdict: 'needs_more_info',
  conf: 0.3,
  host: '192.0.2.10',
  dst: '198.51.100.7',
  status: 'complete',
  when: '1h ago',
  ts: '2026-12-01T10:00:00+00:00',
  alertId: `ev-${id}`,
  isPrimary: true,
  fallback: true,
});

const envelope = (rows: InvestigationRow[]): InvestigationList => ({
  rows,
  total: rows.length,
  running: 0,
  truePositives: 0,
  totalAll: rows.length,
  active: false,
  limit: 500,
  offset: 0,
});

const mount = (path = '/operate') =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Operate />
    </MemoryRouter>,
  );

/** The age in days of the lower bound of the last ledger read. */
const ledgerSinceDays = (): number => {
  const calls = vi.mocked(getStrandedEscalations).mock.calls;
  const since = calls[calls.length - 1]?.[0]?.since;
  return since ? (Date.now() - new Date(since).getTime()) / DAY : Number.NaN;
};

beforeEach(() => {
  vi.mocked(getStrandedEscalations).mockReset().mockResolvedValue({ claims: [], total: 0, settling_minutes: 15 });
  listInvestigations.mockReset().mockResolvedValue(envelope([failed('a'), failed('b')]));
});

describe('Status: the page window', () => {
  it('opens on 30 days and states the window of each scoped panel', async () => {
    mount();
    await waitFor(() => expect(getStrandedEscalations).toHaveBeenCalled());
    expect(ledgerSinceDays()).toBeGreaterThan(29.9);
    expect(ledgerSinceDays()).toBeLessThan(30.1);
    expect(screen.getByTestId('status-window-scope').textContent).toMatch(/the last 30 days/);
    expect(await screen.findByText(/All escalations of the last 30 days have an answer/)).toBeTruthy();
    const window = await screen.findByTestId('kpi-failed-investigations-window');
    expect(window.textContent).toBe(' · last 30 days');
    const call = listInvestigations.mock.calls.find((c) => c[0]?.verdict?.length)?.[0];
    expect((Date.now() - new Date(call.since).getTime()) / DAY).toBeGreaterThan(29.9);
  });

  it('reads 7 days from the address, and the link of the count keeps the window', async () => {
    mount('/operate?range=7d');
    await waitFor(() => expect(getStrandedEscalations).toHaveBeenCalled());
    expect(ledgerSinceDays()).toBeGreaterThan(6.9);
    expect(ledgerSinceDays()).toBeLessThan(7.1);
    const link = await screen.findByRole('link', { name: '2 failed investigations' });
    expect(link.getAttribute('href')).toBe(
      '/investigations?verdict=pipeline_error&errors=live&clock=investigated&range=7d',
    );
    expect(screen.getByTestId('kpi-failed-investigations-window').textContent).toBe(' · last 7 days');
  });

  it('sends both bounds of a custom window', async () => {
    const from = '2026-11-01T00:00:00.000Z';
    const to = '2026-11-03T00:00:00.000Z';
    mount(`/operate?range=custom&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`);
    await waitFor(() => expect(getStrandedEscalations).toHaveBeenCalled());
    const calls = vi.mocked(getStrandedEscalations).mock.calls;
    expect(calls[calls.length - 1]?.[0]).toEqual({ since: from, until: to });
    const call = listInvestigations.mock.calls.find((c) => c[0]?.verdict?.length)?.[0];
    expect(call.since).toBe(from);
    expect(call.until).toBe(to);
    expect(screen.getByTestId('status-window-scope').textContent).toMatch(/window 2026-11-01 00:00 to/);
  });

  it('states the window in the count of the unsettled escalations', async () => {
    vi.mocked(getStrandedEscalations).mockResolvedValue({
      claims: [{ alert_id: 'ev-1', escalated_by: 'analyst', claimed_at: new Date(Date.now() - DAY).toISOString() }],
      total: 1,
      settling_minutes: 15,
    });
    mount();
    expect(await screen.findByText(/1 unsettled · last 30 days/)).toBeTruthy();
  });
});

describe('Status: all time', () => {
  it('offers all time, and the reads then send no bound', async () => {
    mount('/operate?range=all');
    await waitFor(() => expect(getStrandedEscalations).toHaveBeenCalled());
    const calls = vi.mocked(getStrandedEscalations).mock.calls;
    expect(calls[calls.length - 1]?.[0]).toEqual({});
    const call = listInvestigations.mock.calls.find((c) => c[0]?.verdict?.length)?.[0];
    expect(call.since).toBeUndefined();
    expect(screen.getByTestId('status-window-scope').textContent).toMatch(/the escalations: all time\./);
    // An empty ledger at every age states no window.
    expect(await screen.findByText('All escalations have an answer.')).toBeTruthy();
  });
});

// Review of lane H 2026-12-15: the read keeps the last answer while the next
// read is in work. Each panel took its words from the page window and its
// number from the last answer.
describe('Status: each count keeps the window of its answer', () => {
  it('states the old window beside the old counts until the new reads answer', async () => {
    vi.mocked(getStrandedEscalations).mockResolvedValue({
      claims: [{ alert_id: 'ev-1', escalated_by: 'analyst', claimed_at: new Date(Date.now() - DAY).toISOString() }],
      total: 1,
      settling_minutes: 15,
    });
    mount();
    expect(await screen.findByText(/1 unsettled · last 30 days/)).toBeTruthy();
    expect((await screen.findByTestId('kpi-failed-investigations-window')).textContent).toBe(' · last 30 days');
    vi.mocked(getStrandedEscalations).mockImplementation(() => new Promise(() => {}));
    listInvestigations.mockImplementation(() => new Promise(() => {}));
    const ledgerCalls = vi.mocked(getStrandedEscalations).mock.calls.length;
    fireEvent.click(screen.getByRole('button', { name: '7d' }));
    await waitFor(() => expect(vi.mocked(getStrandedEscalations).mock.calls.length).toBeGreaterThan(ledgerCalls));
    expect(screen.getByTestId('status-window-scope').textContent).toMatch(/the last 7 days/);
    expect(screen.queryByText(/unsettled · last 7 days/)).toBeNull();
    expect(screen.getByText(/1 unsettled · last 30 days/)).toBeTruthy();
    expect(screen.getByTestId('kpi-failed-investigations-window').textContent).toBe(' · last 30 days');
    // The link opens the list of the window that the count read.
    expect(screen.getByRole('link', { name: '2 failed investigations' }).getAttribute('href')).toBe(
      '/investigations?verdict=pipeline_error&errors=live&clock=investigated&range=30d',
    );
  });

  it('names the window of the answer in the empty ledger', async () => {
    mount();
    expect(await screen.findByText(/All escalations of the last 30 days have an answer/)).toBeTruthy();
    vi.mocked(getStrandedEscalations).mockImplementation(() => new Promise(() => {}));
    const ledgerCalls = vi.mocked(getStrandedEscalations).mock.calls.length;
    fireEvent.click(screen.getByRole('button', { name: 'all' }));
    await waitFor(() => expect(vi.mocked(getStrandedEscalations).mock.calls.length).toBeGreaterThan(ledgerCalls));
    expect(screen.queryByText('All escalations have an answer.')).toBeNull();
    expect(screen.getByText(/All escalations of the last 30 days have an answer/)).toBeTruthy();
  });
});
