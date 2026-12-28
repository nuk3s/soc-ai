// The time filter of the Status page. The default is 30 days. The filter stands
// in the head of "Escalations awaiting an answer", the one panel that reads it
// (decision D-34 of the dogfood of 1.6.2, SS-06). It stood in the page header,
// under a caveat that most panels ignore it. The failed investigations of
// Auto-Investigate keep a fixed window of 30 days, and state it. The range and a
// custom window stay in the address.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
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

/** The panel that holds the time filter. */
const filterPanel = () =>
  screen.getByTestId('time-segments').closest<HTMLElement>('.rounded-panel');

beforeEach(() => {
  vi.mocked(getStrandedEscalations).mockReset().mockResolvedValue({ claims: [], total: 0, settling_minutes: 15 });
  listInvestigations.mockReset().mockResolvedValue(envelope([failed('a'), failed('b')]));
});

describe('Status: the place of the time filter', () => {
  it('stands in the head of the escalations, and the page opens with no caveat', async () => {
    mount();
    await screen.findByText('Nothing is waiting.');
    const panel = filterPanel();
    expect(panel).not.toBeNull();
    expect(within(panel!).getByRole('heading').textContent).toBe('Escalations awaiting an answer');
    expect(screen.getAllByTestId('time-segments')).toHaveLength(1);
    expect(within(screen.getByTestId('status-header')).queryByTestId('time-segments')).toBeNull();
    expect(screen.queryByText(/The time filter sets the window/)).toBeNull();
    expect(screen.getByText('The state of the grid, the model gateway and the automatic work.')).toBeTruthy();
  });

  it('leaves the read of the failed investigations alone', async () => {
    mount();
    await screen.findByTestId('kpi-failed-investigations-window');
    const reads = listInvestigations.mock.calls.length;
    const ledger = vi.mocked(getStrandedEscalations).mock.calls.length;
    fireEvent.click(screen.getByRole('button', { name: '7d' }));
    await waitFor(() => expect(vi.mocked(getStrandedEscalations).mock.calls.length).toBeGreaterThan(ledger));
    expect(ledgerSinceDays()).toBeLessThan(7.1);
    expect(listInvestigations.mock.calls).toHaveLength(reads);
    expect(screen.getByTestId('kpi-failed-investigations-window').textContent).toBe(' · last 30 days');
  });
});

describe('Status: the page window', () => {
  it('opens on 30 days and states the window of each scoped panel', async () => {
    mount();
    await waitFor(() => expect(getStrandedEscalations).toHaveBeenCalled());
    expect(ledgerSinceDays()).toBeGreaterThan(29.9);
    expect(ledgerSinceDays()).toBeLessThan(30.1);
    expect(await screen.findByText(/All escalations of the last 30 days have an answer/)).toBeTruthy();
    const window = await screen.findByTestId('kpi-failed-investigations-window');
    expect(window.textContent).toBe(' · last 30 days');
    const call = listInvestigations.mock.calls.find((c) => c[0]?.verdict?.length)?.[0];
    expect((Date.now() - new Date(call.since).getTime()) / DAY).toBeGreaterThan(29.9);
  });

  it('reads 7 days from the address, and the failed investigations keep 30 days', async () => {
    mount('/operate?range=7d');
    await waitFor(() => expect(getStrandedEscalations).toHaveBeenCalled());
    expect(ledgerSinceDays()).toBeGreaterThan(6.9);
    expect(ledgerSinceDays()).toBeLessThan(7.1);
    const link = await screen.findByRole('link', { name: '2 failed investigations' });
    expect(link.getAttribute('href')).toBe(
      '/investigations?verdict=pipeline_error&errors=live&clock=investigated&range=30d',
    );
    expect(screen.getByTestId('kpi-failed-investigations-window').textContent).toBe(' · last 30 days');
  });

  it('sends both bounds of a custom window', async () => {
    const from = '2026-11-01T00:00:00.000Z';
    const to = '2026-11-03T00:00:00.000Z';
    mount(`/operate?range=custom&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`);
    await waitFor(() => expect(getStrandedEscalations).toHaveBeenCalled());
    const calls = vi.mocked(getStrandedEscalations).mock.calls;
    expect(calls[calls.length - 1]?.[0]).toEqual({ since: from, until: to });
    expect(await screen.findByText(/All escalations of the window 2026-11-01 00:00 to/)).toBeTruthy();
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
  it('offers all time, and the read then sends no bound', async () => {
    mount('/operate?range=all');
    await waitFor(() => expect(getStrandedEscalations).toHaveBeenCalled());
    const calls = vi.mocked(getStrandedEscalations).mock.calls;
    expect(calls[calls.length - 1]?.[0]).toEqual({});
    // An empty ledger at every age states no window.
    expect(await screen.findByText('All escalations have an answer.')).toBeTruthy();
  });
});

// Review of lane H 2026-12-15: the read keeps the last answer while the next
// read is in work. The panel took its words from the page window and its number
// from the last answer.
describe('Status: each count keeps the window of its answer', () => {
  it('states the old window beside the old count until the new read answers', async () => {
    vi.mocked(getStrandedEscalations).mockResolvedValue({
      claims: [{ alert_id: 'ev-1', escalated_by: 'analyst', claimed_at: new Date(Date.now() - DAY).toISOString() }],
      total: 1,
      settling_minutes: 15,
    });
    mount();
    expect(await screen.findByText(/1 unsettled · last 30 days/)).toBeTruthy();
    vi.mocked(getStrandedEscalations).mockImplementation(() => new Promise(() => {}));
    const ledgerCalls = vi.mocked(getStrandedEscalations).mock.calls.length;
    fireEvent.click(screen.getByRole('button', { name: '7d' }));
    await waitFor(() => expect(vi.mocked(getStrandedEscalations).mock.calls.length).toBeGreaterThan(ledgerCalls));
    expect(screen.getByRole('button', { name: '7d' }).getAttribute('aria-pressed')).toBe('true');
    expect(screen.queryByText(/unsettled · last 7 days/)).toBeNull();
    expect(screen.getByText(/1 unsettled · last 30 days/)).toBeTruthy();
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
